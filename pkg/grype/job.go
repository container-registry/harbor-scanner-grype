package grype

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
)

// JobScanner runs the scan jobs of the queue and stores their reports.
type JobScanner struct {
	runner *Runner
	store  persistence.Store
}

// NewJobScanner returns a scanner for the queue worker.
func NewJobScanner(runner *Runner, store persistence.Store) *JobScanner {
	return &JobScanner{runner: runner, store: store}
}

// Scan makes the one report that the job is for and sets the job to Finished, or
// to Failed with a reason if another try cannot help. After an error the job is
// unchanged, and the queue tries it again. Only a *ScanError has a reason for the
// user; errors of the store are internal. The errors have no credentials.
func (s *JobScanner) Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error {
	capability, err := jobCapability(key)
	if err != nil {
		return s.store.UpdateStatus(ctx, key, job.Failed, err.Error())
	}
	request.Capabilities = []harbor.Capability{capability}

	reports, err := s.runner.Scan(ctx, request)
	if scanErr, ok := errors.AsType[*ScanError](err); ok && !scanErr.Retryable() {
		slog.Warn("Scan failed", slog.String("scan_job", key.String()),
			slog.String("kind", string(scanErr.Kind)), slog.String("reason", scanErr.Reason))
		return s.store.UpdateStatus(ctx, key, job.Failed, scanErr.Reason)
	}
	if err != nil {
		return err
	}

	report := reports.Vulnerability
	if report == nil {
		report = &reports.SBOMs[0]
	}
	if err := s.store.UpdateReport(ctx, key, *report); err != nil {
		return fmt.Errorf("storing the report: %w", err)
	}
	return s.store.UpdateStatus(ctx, key, job.Finished)
}

// jobCapability returns the capability that makes only the report of the job.
func jobCapability(key job.ScanJobKey) (harbor.Capability, error) {
	switch {
	case key.MIMEType.Equal(harbor.MimeTypeSecurityVulnerabilityReport):
		return harbor.Capability{Type: harbor.CapabilityTypeVulnerability}, nil
	case key.MIMEType.Equal(harbor.MimeTypeSecuritySBOMReport):
		return harbor.Capability{
			Type:       harbor.CapabilityTypeSBOM,
			Parameters: &harbor.CapabilityAttributes{SBOMMediaTypes: []harbor.MediaType{key.MediaType}},
		}, nil
	default:
		return harbor.Capability{}, fmt.Errorf("unsupported report type: %q", key.MIMEType)
	}
}
