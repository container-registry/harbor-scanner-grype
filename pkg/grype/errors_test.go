package grype

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testCredentials = credentials{username: "robot$scan", password: "p@ss/w0rd"}

// resolveError is what Syft 1.58.0 prints when it cannot read an image.
func resolveError(imageError string) string {
	const get = "GET https://core:443/v2/library/app/manifests/sha256:11: "
	return "[0000] ERROR could not determine source: errors occurred attempting to resolve 'core:443/library/app@sha256:11':\n" +
		"  - oci-registry: failed to get image descriptor from registry: " + strings.ReplaceAll(imageError, "GET ", get) + "\n" +
		"  - oci-model: failed to fetch descriptor: " + get + "NOT_FOUND: artifact not found\n"
}

func scanError(t *testing.T, err error) *ScanError {
	t.Helper()
	var scanErr *ScanError
	require.ErrorAs(t, err, &scanErr)
	return scanErr
}

func TestFailure_Classes(t *testing.T) {
	testCases := []struct {
		name, stderr string
		kind         ErrorKind
		retryable    bool
	}{
		{"not found", resolveError("GET NOT_FOUND: artifact not found"), ErrorImageNotFound, false},
		{"unknown manifest", resolveError("GET MANIFEST_UNKNOWN: Requested entity was not found."), ErrorImageNotFound, false},
		{"unauthorized", resolveError("GET UNAUTHORIZED: unauthorized to access repository: auth/x, action: pull"), ErrorUnauthorized, false},
		{"denied", resolveError("GET DENIED: denied"), ErrorUnauthorized, false},
		{"403 without a code", resolveError("GET unexpected status code 403 Forbidden: no"), ErrorUnauthorized, false},
		{"rate limited", resolveError("GET TOOMANYREQUESTS: slow down"), ErrorRateLimited, true},
		{"unavailable", resolveError("GET unexpected status code 503 Service Unavailable: <html>down</html>"), ErrorRegistryUnreachable, true},
		{"refused", resolveError(`Get "https://localhost:1/v2/": dial tcp [::1]:1: connect: connection refused`), ErrorRegistryUnreachable, true},
		{"unknown host", resolveError(`Get "https://nohost.invalid:443/v2/": dial tcp: lookup nohost.invalid on 127.0.0.53:53: no such host`), ErrorRegistryUnreachable, true},
		{"unknown CA", resolveError(`Get "https://localhost:1/v2/": tls: failed to verify certificate: x509: certificate signed by unknown authority; ` +
			`Get "http://localhost:1/v2/": read tcp 127.0.0.1:4->127.0.0.1:1: read: connection reset by peer`), ErrorTLS, false},
		{"plain HTTP", resolveError(`Get "https://core:80/v2/": http: server gave HTTP response to HTTPS client`), ErrorTLS, false},
		{"no database", "[0000] ERROR failed to load vulnerability db: database does not exist\n", ErrorDatabase, false},
		{"Go out of memory", "fatal error: runtime: out of memory\n\ngoroutine 1", ErrorOutOfMemory, false},
		{"something else", "[0001] ERROR failed to catalog: unable to decode sbom: sbom format not recognized\n", ErrorUnknown, false},
		{"nothing", "", ErrorUnknown, false},
	}
	exit1 := exec.Command("/bin/sh", "-c", "exit 1").Run()
	require.Error(t, exit1)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := scanError(t, failure(t.Context(), "syft", output{stderr: writeFile(t, tc.stderr)}, exit1, testCredentials))
			assert.Equal(t, tc.kind, err.Kind, err.Reason)
			assert.Equal(t, tc.retryable, err.Retryable())
			assert.NotEmpty(t, err.Error())
		})
	}
}

func TestFailure_Reasons(t *testing.T) {
	err := failure(t.Context(), "grype", output{stderr: writeFile(t, "[0000] ERROR failed to load vulnerability db: the vulnerability database was built 18 hours ago (max allowed age is 1 hour)\n")}, errors.New("x"), credentials{})
	require.EqualError(t, err, "the vulnerability database cannot be used: the vulnerability database was built 18 hours ago (max allowed age is 1 hour)")

	long := "[0000]  WARN first\n[0000] ERROR a\n\tb " + strings.Repeat("ä", maxDetail)
	err = failure(t.Context(), "syft", output{stderr: writeFile(t, long)}, errors.New("x"), credentials{})
	assert.True(t, strings.HasPrefix(err.Error(), "syft failed: a b ää"), err.Error())
	assert.Less(t, len(err.Error()), maxDetail+50)
}

// Without diagnostics there is only an error of the adapter. It can have a local
// path, so it goes to the log and not to the user.
func TestFailure_WithoutDiagnostics(t *testing.T) {
	const notRun = "the scanner program could not be run, see the adapter log"
	_, noFile := createFile("/does/not/exist/syft.out")
	require.Error(t, noFile)
	noProgram := exec.Command("/does/not/exist/syft").Run()
	require.Error(t, noProgram)
	exit1 := exec.Command("/bin/sh", "-c", "exit 1").Run()
	require.Error(t, exit1)
	pathError := func(errno syscall.Errno) error {
		return fmt.Errorf("creating an output file: %w", &os.PathError{Op: "open", Path: "/does/not/exist", Err: errno})
	}
	testCases := map[string]struct {
		err       error
		reason    string
		retryable bool
	}{
		"no output file": {noFile, notRun, false},
		"no program":     {noProgram, notRun, false},
		"not executable": {&os.PathError{Op: "fork/exec", Path: "/does/not/exist", Err: syscall.EACCES}, notRun, false},
		"disk full":      {pathError(syscall.ENOSPC), notRun, true},
		"no process":     {&os.PathError{Op: "fork/exec", Path: "/does/not/exist", Err: syscall.EAGAIN}, notRun, true},
		"no message":     {exit1, "syft failed without a message, see the adapter log", false},
	}
	for name, tc := range testCases {
		for stderr, path := range map[string]string{"empty": writeFile(t, " \n"), "missing": "/does/not/exist/syft.err"} {
			t.Run(name+", diagnostics "+stderr, func(t *testing.T) {
				logs := captureLogs(t)
				err := scanError(t, failure(t.Context(), "syft", output{stderr: path}, tc.err, testCredentials))
				assert.Equal(t, tc.reason, err.UserReason())
				assert.Equal(t, tc.retryable, err.Retryable())
				assert.Contains(t, logs.String(), tc.err.Error())
				assert.Contains(t, logs.String(), "tool=syft")
			})
		}
	}
}

func TestFailure_Ended(t *testing.T) {
	killed := exec.Command("/bin/sh", "-c", "kill -9 $$").Run()
	out := output{stderr: writeFile(t, "")}
	assert.Equal(t, ErrorOutOfMemory, scanError(t, failure(t.Context(), "syft", out, killed, credentials{})).Kind)

	ctx, cancel := context.WithTimeout(t.Context(), time.Nanosecond)
	defer cancel()
	<-ctx.Done()
	assert.Equal(t, ErrorTimeout, scanError(t, failure(ctx, "syft", out, killed, credentials{})).Kind)

	// The caller has stopped the scan, so this says nothing about the image.
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	assert.Equal(t, context.Canceled, failure(ctx, "syft", out, killed, credentials{}))
}

func TestFailure_NoCredentials(t *testing.T) {
	stderr := "[0000] ERROR robot$scan p@ss/w0rd cm9ib3Qkc2NhbjpwQHNzL3cwcmQ= p%40ss%2Fw0rd robot%24scan " +
		"https://other:s3cret@proxy:3128/x https://s3.example.com/blob?X-Amz-Signature=abcdef core:443/a/b@sha256:11\n"
	err := failure(t.Context(), "syft", output{stderr: writeFile(t, stderr)}, errors.New("x"), testCredentials)
	require.EqualError(t, err, "syft failed: [redacted] [redacted] [redacted] [redacted] [redacted] "+
		"https://[redacted]@proxy:3128/x https://s3.example.com/blob?[redacted] core:443/a/b@sha256:11")
}

// The reason of a known class can carry a part of the diagnostics.
func TestFailure_ClassifiedReasonHasNoCredentials(t *testing.T) {
	stderr := "[0000] ERROR failed to load vulnerability db: fetching https://robot$scan:p%40ss%2Fw0rd@db.example.com/listing.json: p@ss/w0rd\n"
	err := scanError(t, failure(t.Context(), "grype", output{stderr: writeFile(t, stderr)}, errors.New("x"), testCredentials))
	assert.Equal(t, ErrorDatabase, err.Kind)
	assert.NotContains(t, err.UserReason(), "p@ss")
	assert.NotContains(t, err.UserReason(), "p%40ss")
	assert.NotContains(t, err.UserReason(), "robot")
}

// An answer that no marker covers has its text in the log and not in Harbor.
func TestFailure_UnknownRegistryAnswer(t *testing.T) {
	logs := captureLogs(t)
	stderr := resolveError("GET unexpected status code 400 Bad Request: malformed HTTP Authorization header p@ss/w0rd")
	exit1 := exec.Command("/bin/sh", "-c", "exit 1").Run()
	err := scanError(t, failure(t.Context(), "syft", output{stderr: writeFile(t, stderr)}, exit1, testCredentials))
	assert.Equal(t, ErrorUnknown, err.Kind)
	assert.Equal(t, "the registry answered in a way that the scan cannot use, see the adapter log", err.UserReason())
	assert.Contains(t, logs.String(), "malformed HTTP Authorization header")
	assert.NotContains(t, logs.String(), "p@ss")
}

// The white space of the diagnostics changes only after the password is gone.
func TestFailure_PasswordWithSpaces(t *testing.T) {
	secrets := credentials{username: "scanner", password: "two  spaces"}
	for _, stderr := range []string{"[0000] ERROR bad login two  spaces\n", resolveError("odd answer two  spaces")} {
		logs := captureLogs(t)
		err := scanError(t, failure(t.Context(), "syft", output{stderr: writeFile(t, stderr)}, errors.New("x"), secrets))
		assert.NotContains(t, err.UserReason()+logs.String(), "two spaces")
	}
}

// No part of a password stays, wherever the reason is cut.
func TestFailure_PasswordAtTheCut(t *testing.T) {
	secrets := credentials{username: "scanner", password: "Zq7Zq7Zq7Zq7"}
	for _, prefix := range []string{"failed to load vulnerability db: ", "[0000] ERROR "} {
		for length := maxDetail - 80; length <= maxDetail; length++ {
			stderr := prefix + strings.Repeat("a", length) + secrets.password
			err := scanError(t, failure(t.Context(), "grype", output{stderr: writeFile(t, stderr)}, errors.New("x"), secrets))
			assert.NotContains(t, err.UserReason(), "Zq")
		}
	}
}

func TestReadTail(t *testing.T) {
	for content, want := range map[string]string{
		"789":              "789",
		"0123456789":       "",
		"first\nsecond\nx": "x",
		"first\nsecond\n":  "second\n",
		"\n1234567":        "1234567",
		"012345 78\n":      "",
	} {
		tail, err := readTail(writeFile(t, content), 7)
		require.NoError(t, err)
		assert.Equal(t, want, tail, content)
	}
}

// The start of the window can be inside a password.
func TestFailure_PasswordAtTheStartOfTheTail(t *testing.T) {
	secrets := credentials{username: "scanner", password: "Zq7Zq7 Zq7Zq7"}
	exit1 := exec.Command("/bin/sh", "-c", "exit 1").Run()
	for end, want := range map[string]string{
		"\nthe reason": "grype failed: the reason",
		" the reason":  "grype failed without a message, see the adapter log",
	} {
		for cut := range len(secrets.password) {
			stderr := "first " + secrets.password + strings.Repeat("a", maxDiagnostics-cut-len(end)) + end
			err := scanError(t, failure(t.Context(), "grype", output{stderr: writeFile(t, stderr)}, exit1, secrets))
			assert.Equal(t, want, err.UserReason())
		}
	}
}
