package grype

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// Reports is the result of one scan.
type Reports struct {
	// Vulnerability is nil if the request does not ask for it.
	Vulnerability *harbor.ScanReport
	// SBOMs has a report for each requested format, in the order of the request.
	SBOMs []harbor.ScanReport
}

// Scan reads the image once and makes each report that the capabilities of the
// request ask for. If one report fails, there is no result at all.
//
// A *ScanError tells why the image has no result, in words for the users of
// Harbor. Any other error means that the scan was interrupted, for example by
// the end of ctx, and says nothing about the image. No error has a credential.
func (r *Runner) Scan(ctx context.Context, request harbor.ScanRequest) (Reports, error) {
	image, err := newTarget(request)
	if err != nil {
		return Reports{}, &ScanError{ErrorUnknown, err.Error()}
	}

	// The time of a database update does not count as scan time.
	if err := r.rLockDatabase(ctx); err != nil {
		return Reports{}, err
	}
	defer r.databaseLock.RUnlock()
	ctx, cancel := context.WithTimeout(ctx, r.config.Timeout)
	defer cancel()

	w, err := newWorkspace(r.config.ReportsDir)
	if err != nil {
		return Reports{}, err
	}
	defer w.remove()
	if r.config.DebugMode {
		w.variables = []string{"SYFT_LOG_LEVEL=debug", "GRYPE_LOG_LEVEL=debug"}
		defer w.logDiagnostics(image.credentials)
	}

	started := time.Now()
	reports, err := r.scan(ctx, w, image, request)
	if err != nil {
		return Reports{}, err
	}
	slog.Info("Scan finished", slog.String("image", image.ref), slog.Duration("duration", time.Since(started)))
	return reports, nil
}

// databasePollInterval is how often a scan looks at a database update that
// holds the lock.
const databasePollInterval = 50 * time.Millisecond

// rLockDatabase waits for the end of a database update, or for the end of ctx.
// It starts no goroutine, so canceled scans leave nothing behind. It returns
// with the lock only if ctx is still alive.
func (r *Runner) rLockDatabase(ctx context.Context) error {
	ticker := time.NewTicker(databasePollInterval)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.databaseLock.TryRLock() {
			if err := ctx.Err(); err != nil {
				r.databaseLock.RUnlock()
				return err
			}
			return nil
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (r *Runner) scan(ctx context.Context, w *workspace, image target, request harbor.ScanRequest) (Reports, error) {
	vulnerabilities, mediaTypes := requestedReports(request)
	scanner, err := r.Scanner(ctx)
	if err != nil {
		return Reports{}, err
	}
	if vulnerabilities {
		// Without a database, there is no reason to pull the image.
		if err := r.checkDatabase(ctx, w); err != nil {
			return Reports{}, err
		}
	}
	packages, err := w.createSBOM(ctx, r.config.SyftBinary, image, r.config.Insecure)
	if err != nil {
		return Reports{}, err
	}

	var reports Reports
	if vulnerabilities {
		var list vulnerabilityList
		if err := w.matchSBOM(ctx, r.config.Binary, r.databaseEnviron(), packages, list.add); err != nil {
			return Reports{}, err
		}
		report := list.report(request.Artifact, scanner, time.Now().UTC())
		reports.Vulnerability = &report
	}
	for _, mediaType := range mediaTypes {
		document, err := w.convertSBOM(ctx, r.config.SyftBinary, packages, mediaType)
		if err != nil {
			return Reports{}, err
		}
		reports.SBOMs = append(reports.SBOMs, sbomReport(request.Artifact, scanner, time.Now().UTC(), mediaType, document))
	}
	return reports, nil
}

// requestedReports reads the capabilities. A request without any wants a
// vulnerability report, as in the API of the adapter.
func requestedReports(request harbor.ScanRequest) (vulnerabilities bool, mediaTypes []harbor.MediaType) {
	vulnerabilities = len(request.Capabilities) == 0
	for _, capability := range request.Capabilities {
		switch {
		case capability.Type == harbor.CapabilityTypeVulnerability:
			vulnerabilities = true
		case capability.Type == harbor.CapabilityTypeSBOM && capability.Parameters != nil:
			mediaTypes = append(mediaTypes, capability.Parameters.SBOMMediaTypes...)
		}
	}
	return vulnerabilities, mediaTypes
}

// Scanner returns the scanner block for reports and metadata. It asks Grype for
// its version once.
func (r *Runner) Scanner(ctx context.Context) (harbor.Scanner, error) {
	r.scannerLock.Lock()
	defer r.scannerLock.Unlock()
	if r.scanner.Version != "" {
		return r.scanner, nil
	}
	w, err := newWorkspace(r.config.ReportsDir)
	if err != nil {
		return harbor.Scanner{}, err
	}
	defer w.remove()
	out, err := w.run(ctx, command{name: "version", binary: r.config.Binary, args: []string{"version", "-o", "json"}})
	if err != nil {
		return harbor.Scanner{}, failure(ctx, "grype", out, err, credentials{})
	}
	var document struct{ Version string }
	content, err := os.ReadFile(out.stdout)
	if err == nil {
		err = json.Unmarshal(content, &document)
	}
	if err == nil && document.Version == "" {
		err = errors.New("no version")
	}
	if err != nil {
		return harbor.Scanner{}, incompleteReport("grype", err)
	}
	r.scanner = harbor.Scanner{Name: "Grype", Vendor: "Anchore", Version: document.Version}
	return r.scanner, nil
}

// logDiagnostics logs the end of what each command has written as diagnostics.
func (w *workspace) logDiagnostics(secrets credentials) {
	paths, _ := filepath.Glob(filepath.Join(w.dir, "*.err"))
	for _, path := range paths {
		if text, err := readTail(path, maxDiagnostics); err == nil && text != "" {
			slog.Debug("Scanner output", slog.String("command", filepath.Base(path)), slog.String("output", secrets.redact(text)))
		}
	}
}
