package grype

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
)

// ErrorKind is the class of a failed scan.
type ErrorKind string

const (
	ErrorImageNotFound       ErrorKind = "image not found"
	ErrorUnauthorized        ErrorKind = "unauthorized"
	ErrorRegistryUnreachable ErrorKind = "registry unreachable"
	ErrorTLS                 ErrorKind = "TLS"
	ErrorRateLimited         ErrorKind = "rate limited"
	ErrorNotAnImage          ErrorKind = "not an image"
	ErrorDatabase            ErrorKind = "vulnerability database"
	ErrorUnknownDistro       ErrorKind = "unknown distribution"
	ErrorTimeout             ErrorKind = "timeout"
	ErrorOutOfMemory         ErrorKind = "out of memory"
	ErrorIncompleteReport    ErrorKind = "incomplete report"
	ErrorNotRun              ErrorKind = "program not run"
	ErrorNoResources         ErrorKind = "no resources to run the program"
	ErrorUnknown             ErrorKind = "unknown"
)

// ScanError is the reason why a scan has no result. Its text is shown to the
// users of Harbor and never contains a credential.
type ScanError struct {
	Kind   ErrorKind
	Reason string
}

func (e *ScanError) Error() string { return e.Reason }

// UserReason makes the reason the one that the queue shows; see queue.UserError.
func (e *ScanError) UserReason() string { return e.Reason }

// Retryable reports whether the same scan can succeed a moment later.
func (e *ScanError) Retryable() bool {
	switch e.Kind {
	case ErrorRegistryUnreachable, ErrorRateLimited, ErrorIncompleteReport, ErrorNoResources:
		return true
	default:
		return false
	}
}

// maxDiagnostics bounds how much of the standard error output is looked at.
const maxDiagnostics = 64 << 10

// maxDetail bounds the part of it that ends up in a reason.
const maxDetail = 500

// failure returns the error for a command that did not succeed. It is the error
// of ctx if the caller has canceled the scan, and otherwise a *ScanError.
func failure(ctx context.Context, tool string, out output, err error, secrets credentials) error {
	switch ctxErr := ctx.Err(); {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		return &ScanError{ErrorTimeout, "the scan did not finish within the time limit"}
	case ctxErr != nil:
		return ctxErr
	}

	diagnostics, readErr := readTail(out.stderr, maxDiagnostics)
	if readErr != nil {
		diagnostics = ""
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok &&
		(exitErr.String() == "signal: killed" || strings.Contains(diagnostics, "fatal error: runtime: out of memory")) {
		return &ScanError{ErrorOutOfMemory, tool + " was killed, most likely because it ran out of memory"}
	}

	if kind, reason := classify(diagnostics); kind != ErrorUnknown {
		// Cut last: half a password would not be recognized.
		return &ScanError{kind, truncate(secrets.redact(reason), maxDetail)}
	}
	// Before the white space changes, because a password can contain it.
	detail := secrets.redact(diagnostics)
	if strings.Contains(detail, "could not determine source") {
		// The registry answered in a way that none of the known markers covers.
		slog.Error("Reading the image from the registry failed", slog.String("tool", tool),
			slog.String("diagnostics", truncate(strings.Join(strings.Fields(detail), " "), maxDetail)))
		return &ScanError{ErrorUnknown, "the registry answered in a way that the scan cannot use, see the adapter log"}
	}
	if i := strings.LastIndex(detail, " ERROR "); i >= 0 {
		detail = detail[i+len(" ERROR "):]
	}
	detail = strings.Join(strings.Fields(detail), " ")
	if detail == "" {
		return withoutDiagnostics(tool, err, readErr)
	}
	return &ScanError{ErrorUnknown, fmt.Sprintf("%s failed: %s", tool, truncate(detail, maxDetail))}
}

// withoutDiagnostics returns the error for a command that has not written why it
// failed. What is known can have a local path in it, so it is only logged.
func withoutDiagnostics(tool string, err, readErr error) *ScanError {
	slog.Error("Running a scanner failed", slog.String("tool", tool), slog.Any("err", err),
		slog.Any("diagnostics_err", readErr))
	if _, ok := errors.AsType[*exec.ExitError](err); ok {
		return &ScanError{ErrorUnknown, tool + " failed without a message, see the adapter log"}
	}
	kind := ErrorNotRun
	for _, temporary := range []error{syscall.EAGAIN, syscall.ENOMEM, syscall.EMFILE, syscall.ENFILE, syscall.ENOSPC} {
		if errors.Is(err, temporary) {
			kind = ErrorNoResources
		}
	}
	return &ScanError{kind, "the scanner program could not be run, see the adapter log"}
}

// classify reads the diagnostics of Syft or Grype. The markers cannot occur in
// a repository name, which is in lower case and has no colon.
func classify(diagnostics string) (ErrorKind, string) {
	// Both tools try to read an image first and an AI model second. The second
	// message is about something that the scan does not want.
	if _, after, ok := strings.Cut(diagnostics, "- oci-registry: "); ok {
		diagnostics, _, _ = strings.Cut(after, "- oci-model: ")
	}
	has := func(markers ...string) bool {
		for _, marker := range markers {
			if strings.Contains(diagnostics, marker) {
				return true
			}
		}
		return false
	}
	switch {
	case has("failed to load vulnerability db: "):
		_, detail, _ := strings.Cut(diagnostics, "failed to load vulnerability db: ")
		return ErrorDatabase, "the vulnerability database cannot be used: " + strings.TrimSpace(detail)
	case has("TOOMANYREQUESTS: ", "status code 429 "):
		return ErrorRateLimited, "the registry limits the number of requests, try again later"
	case has("NOT_FOUND: ", "MANIFEST_UNKNOWN: ", "NAME_UNKNOWN: ", "BLOB_UNKNOWN: ", "status code 404 "):
		return ErrorImageNotFound, "the image does not exist in the registry"
	case has("UNAUTHORIZED: ", "DENIED: ", "status code 401 ", "status code 403 "):
		return ErrorUnauthorized, "the registry refused the credentials of the scan"
	case has("x509: ", "tls: "):
		return ErrorTLS, "the TLS certificate of the registry cannot be verified"
	case has("server gave HTTP response to HTTPS client"):
		return ErrorTLS, "the registry does not use TLS, but its URL starts with https"
	case has("dial tcp", "no such host", "connection refused", "connection reset by peer", "i/o timeout", "TLS handshake timeout",
		"status code 500 ", "status code 502 ", "status code 503 ", "status code 504 "):
		return ErrorRegistryUnreachable, "the registry cannot be reached or does not work"
	}
	return ErrorUnknown, ""
}

// credentials are the username and the password for the registry.
type credentials struct {
	username, password string
}

// basic returns the content of a Basic authorization, or "" without credentials.
func (c credentials) basic() string {
	if c == (credentials{}) {
		return ""
	}
	return base64.StdEncoding.EncodeToString([]byte(c.username + ":" + c.password))
}

var (
	urlUserinfo = regexp.MustCompile(`://[^/\s"']*@`)
	// The storage behind a registry often gets signed URLs.
	urlQuery = regexp.MustCompile(`(://[^\s"'?]*)\?[^\s"']*`)
)

// redact removes the credentials and the secret parts of URLs from text.
func (c credentials) redact(text string) string {
	const mask = "[redacted]"
	for _, secret := range []string{
		c.basic(),
		c.password, url.QueryEscape(c.password), url.PathEscape(c.password),
		c.username, url.QueryEscape(c.username), url.PathEscape(c.username),
	} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, mask)
		}
	}
	text = urlUserinfo.ReplaceAllString(text, "://"+mask+"@")
	return urlQuery.ReplaceAllString(text, "$1?"+mask)
}

func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return strings.ToValidUTF8(text[:limit], "") + "..."
}

// readTail returns at most the last limit bytes of a file. It leaves out the
// line that the limit cuts, which could start with half a password.
func readTail(path string, limit int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	start := info.Size() - limit
	if start <= 0 {
		content, err := io.ReadAll(io.LimitReader(file, limit))
		return strings.ToValidUTF8(string(content), ""), err
	}
	// One byte more, because a line break in front of the window means that its
	// first line is complete.
	content, err := io.ReadAll(io.NewSectionReader(file, start-1, limit+1))
	_, text, _ := strings.Cut(string(content), "\n")
	return strings.ToValidUTF8(text, ""), err
}
