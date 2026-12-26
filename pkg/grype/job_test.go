package grype

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
	"github.com/container-registry/harbor-scanner-grype/pkg/queue"
)

var _ queue.Scanner = (*JobScanner)(nil)

// requireUserReason checks what the queue shows to the user after err. An empty
// reason means that err is internal.
func requireUserReason(t *testing.T, err error, reason string) {
	t.Helper()
	require.Error(t, err)
	userErr, ok := errors.AsType[queue.UserError](err)
	require.Equal(t, reason != "", ok, err)
	if ok {
		require.Equal(t, reason, userErr.UserReason())
	}
}

// fakeStore records what a scan writes, in order.
type fakeStore struct {
	persistence.Store
	writes    []string
	report    harbor.ScanReport
	reportErr error
}

func (s *fakeStore) UpdateStatus(_ context.Context, _ job.ScanJobKey, status job.ScanJobStatus, messages ...string) error {
	s.writes = append(s.writes, strings.Join(append([]string{status.String()}, messages...), ": "))
	return nil
}

func (s *fakeStore) UpdateReport(_ context.Context, _ job.ScanJobKey, report harbor.ScanReport) error {
	s.writes = append(s.writes, "report")
	s.report = report
	return s.reportErr
}

var (
	vulnerabilityKey = job.ScanJobKey{ID: "job-1", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
	sbomKey          = job.ScanJobKey{ID: "job-1", MIMEType: harbor.MimeTypeSecuritySBOMReport, MediaType: harbor.MediaTypeSPDX}
)

func TestJobScanner_StoresOnlyTheReportOfTheJob(t *testing.T) {
	r := newTestRunner(t, scanRuns(t)...)
	store := &fakeStore{}
	require.NoError(t, NewJobScanner(r, store).Scan(t.Context(), vulnerabilityKey, vulnerabilityAndSBOMRequest()))
	// The queue has already set the job to Pending.
	assert.Equal(t, []string{"report", "Finished"}, store.writes)
	assert.Len(t, store.report.Vulnerabilities, 3)
	assert.Len(t, commands(t, r.config.SyftBinary), 1)

	store = &fakeStore{}
	require.NoError(t, NewJobScanner(r, store).Scan(t.Context(), sbomKey, vulnerabilityAndSBOMRequest()))
	assert.Equal(t, []string{"report", "Finished"}, store.writes)
	assert.Equal(t, harbor.MediaTypeSPDX, store.report.MediaType)
	assert.NotNil(t, store.report.SBOM)
	assert.Empty(t, store.report.Vulnerabilities)
}

func TestJobScanner_Failures(t *testing.T) {
	stderr := func(imageError string) string { return writeFile(t, resolveError(imageError)) }
	unknownType := job.ScanJobKey{ID: "job-1", MIMEType: harbor.MimeTypeError}
	testCases := []struct {
		name   string
		key    job.ScanJobKey
		run    fakeRun
		writes []string
		err    string
	}{
		{
			"permanent", vulnerabilityKey,
			fakeRun{Args: "scan", Stderr: stderr("GET NOT_FOUND: x"), ExitCode: 1},
			[]string{"Failed: the image does not exist in the registry"},
			"",
		},
		{
			"unknown distribution", vulnerabilityKey,
			fakeRun{Args: "sbom:", Stdout: "testdata/grype-unknown-distro.json"},
			[]string{"Failed: operating system not recognized; no vulnerability data applies"},
			"",
		},
		{
			"another try can help", vulnerabilityKey,
			fakeRun{Args: "scan", Stderr: stderr("GET TOOMANYREQUESTS: x"), ExitCode: 1},
			nil, "the registry limits the number of requests, try again later",
		},
		{
			"unknown report type", unknownType,
			fakeRun{},
			[]string{`Failed: unsupported report type: "application/vnd.scanner.adapter.error+json; version=1.0"`},
			"",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			store := &fakeStore{}
			err := NewJobScanner(newTestRunner(t, scanRuns(t, tc.run)...), store).Scan(t.Context(), tc.key, vulnerabilityAndSBOMRequest())
			assert.Equal(t, tc.writes, store.writes)
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tc.err)
				requireUserReason(t, err, tc.err)
			}
		})
	}
}

func TestJobScanner_Interrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	store := &fakeStore{}
	require.ErrorIs(t, NewJobScanner(newTestRunner(t, scanRuns(t)...), store).Scan(ctx, vulnerabilityKey, vulnerabilityAndSBOMRequest()), context.Canceled)
	assert.Empty(t, store.writes)

	// Without its report, the job must not become Finished.
	store = &fakeStore{reportErr: errors.New("lost lease")}
	err := NewJobScanner(newTestRunner(t, scanRuns(t)...), store).Scan(t.Context(), vulnerabilityKey, vulnerabilityAndSBOMRequest())
	require.ErrorContains(t, err, "lost lease")
	requireUserReason(t, err, "")
	assert.Equal(t, []string{"report"}, store.writes)
}

func TestJobScanner_KeepsInternalErrorsInternal(t *testing.T) {
	r := newTestRunner(t, scanRuns(t)...)
	r.config.ReportsDir = "/does/not/exist"
	store := &fakeStore{}
	err := NewJobScanner(r, store).Scan(t.Context(), vulnerabilityKey, vulnerabilityAndSBOMRequest())
	require.ErrorContains(t, err, "/does/not/exist")
	requireUserReason(t, err, "")
	assert.Empty(t, store.writes)
}

func TestJobScanner_HidesThePathOfAMissingProgram(t *testing.T) {
	r := newTestRunner(t, scanRuns(t)...)
	r.config.SyftBinary = "/does/not/exist/syft"
	store := &fakeStore{}
	require.NoError(t, NewJobScanner(r, store).Scan(t.Context(), vulnerabilityKey, vulnerabilityAndSBOMRequest()))
	assert.Equal(t, []string{"Failed: the scanner program could not be run, see the adapter log"}, store.writes)
}
