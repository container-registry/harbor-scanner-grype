package grype

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// scanRuns are the runs for a scan that works. A run in front of them wins.
func scanRuns(t *testing.T, first ...fakeRun) []fakeRun {
	return append(
		first,
		fakeRun{Args: "version", Stdout: writeFile(t, `{"application": "grype", "version": "0.124.0"}`)},
		statusRun(t, validStatus, 0),
		fakeRun{Args: "scan", Stdout: "testdata/syft-debian.json"},
		fakeRun{Args: "sbom:", Stdout: "testdata/grype-debian.json"},
		fakeRun{Args: "convert", Stdout: "testdata/syft-spdx.json"},
	)
}

func vulnerabilityAndSBOMRequest() harbor.ScanRequest {
	request := testRequest("https://core", testCredentials)
	request.Capabilities = []harbor.Capability{
		{Type: harbor.CapabilityTypeVulnerability},
		{Type: harbor.CapabilityTypeSBOM, Parameters: &harbor.CapabilityAttributes{SBOMMediaTypes: []harbor.MediaType{harbor.MediaTypeSPDX}}},
	}
	return request
}

func TestScan(t *testing.T) {
	r := newTestRunner(t, scanRuns(t)...)
	request := vulnerabilityAndSBOMRequest()
	reports, err := r.Scan(t.Context(), request)
	require.NoError(t, err)

	require.NotNil(t, reports.Vulnerability)
	assert.Len(t, reports.Vulnerability.Vulnerabilities, 3)
	assert.Equal(t, harbor.SevLow, reports.Vulnerability.Severity)
	require.Len(t, reports.SBOMs, 1)
	assert.Equal(t, harbor.MediaTypeSPDX, reports.SBOMs[0].MediaType)
	for _, report := range []harbor.ScanReport{*reports.Vulnerability, reports.SBOMs[0]} {
		assert.Equal(t, request.Artifact, report.Artifact)
		assert.Equal(t, testScanner, report.Scanner)
		assert.WithinDuration(t, time.Now(), report.GeneratedAt, time.Minute)
	}
	assertNoWorkspace(t, r)

	// One pull, and the credentials only in the environment of that process.
	syft, grype := fakeCalls(t, r.config.SyftBinary), fakeCalls(t, r.config.Binary)
	require.Len(t, syft, 2)
	assert.Equal(t, "scan", syft[0].Args[0])
	assert.Contains(t, syft[0].Env, "SYFT_REGISTRY_AUTH_PASSWORD="+testCredentials.password)
	for _, call := range append(grype, syft[1]) {
		assert.NotContains(t, strings.Join(append(call.Env, call.Args...), " "), testCredentials.password)
	}

	// The version is read once.
	_, err = r.Scan(t.Context(), request)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(strings.Join(commands(t, r.config.Binary), "\n"), "version"))
}

func TestScan_OnlySBOMNeedsNoDatabase(t *testing.T) {
	r := newTestRunner(t, scanRuns(t, statusRun(t, missingStatus, 1))...)
	request := vulnerabilityAndSBOMRequest()
	request.Capabilities = request.Capabilities[1:]
	reports, err := r.Scan(t.Context(), request)
	require.NoError(t, err)
	assert.Nil(t, reports.Vulnerability)
	assert.Len(t, reports.SBOMs, 1)
	assert.Equal(t, []string{"version -o json"}, commands(t, r.config.Binary))
}

func TestScan_NoDatabaseMeansNoPull(t *testing.T) {
	r := newTestRunner(t, scanRuns(t, statusRun(t, missingStatus, 1))...)
	_, err := r.Scan(t.Context(), testRequest("https://core", testCredentials))
	assert.Equal(t, ErrorDatabase, scanError(t, err).Kind)
	assert.Empty(t, commands(t, r.config.SyftBinary))
}

func TestScan_Failures(t *testing.T) {
	testCases := []struct {
		name string
		run  fakeRun
		kind ErrorKind
	}{
		{"version", fakeRun{Args: "version", Stdout: writeFile(t, "{}")}, ErrorIncompleteReport},
		{"version exit code", fakeRun{Args: "version", ExitCode: 1}, ErrorUnknown},
		{"interrupted pull", fakeRun{Args: "scan"}, ErrorIncompleteReport},
		{"unknown distribution", fakeRun{Args: "sbom:", Stdout: "testdata/grype-unknown-distro.json"}, ErrorUnknownDistro},
		{"interrupted match", fakeRun{Args: "sbom:"}, ErrorIncompleteReport},
		{"interrupted conversion", fakeRun{Args: "convert"}, ErrorIncompleteReport},
		{"timeout", fakeRun{Args: "scan", Hang: true}, ErrorTimeout},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRunner(t, scanRuns(t, tc.run)...)
			if tc.run.Hang {
				r.config.Timeout = time.Second
			}
			reports, err := r.Scan(t.Context(), vulnerabilityAndSBOMRequest())
			assert.Equal(t, tc.kind, scanError(t, err).Kind)
			assert.Equal(t, Reports{}, reports)
			assertNoWorkspace(t, r)
		})
	}

	request := testRequest("https://core", credentials{})
	request.Registry.Authorization = "Bearer s3cret"
	_, err := newTestRunner(t).Scan(t.Context(), request)
	require.EqualError(t, scanError(t, err), "the registry authorization is not Basic with a username and a password")
}

func TestScan_CanceledByTheCaller(t *testing.T) {
	r := newTestRunner(t, scanRuns(t, fakeRun{Args: "scan", Hang: true})...)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		for ctx.Err() == nil && !fileExists(r.config.SyftBinary+".json.child") {
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()
	_, err := r.Scan(ctx, testRequest("https://core", testCredentials))
	assert.Equal(t, context.Canceled, err)
	assertNoWorkspace(t, r)
}

func TestScan_DebugMode(t *testing.T) {
	var log bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))

	stderr := writeFile(t, "[0000] DEBUG login robot$scan p@ss/w0rd\n")
	r := newTestRunner(t, scanRuns(t, fakeRun{Args: "scan", Stdout: "testdata/syft-debian.json", Stderr: stderr})...)
	r.config.DebugMode = true
	_, err := r.Scan(t.Context(), testRequest("https://core", testCredentials))
	require.NoError(t, err)
	assert.Contains(t, log.String(), "DEBUG login [redacted] [redacted]")
	assert.NotContains(t, log.String(), testCredentials.password)
	assert.NotContains(t, log.String(), testCredentials.basic())
	assert.Contains(t, fakeCalls(t, r.config.SyftBinary)[0].Env, "SYFT_LOG_LEVEL=debug")
}
