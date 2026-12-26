package redis

import (
	"bytes"
	"compress/gzip"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
)

// The keys are spelled out because a change to them loses the stored jobs.
const (
	jobKey    = "test:store:scan-job:123:application/vnd.security.vulnerability.report; version=1.1"
	reportKey = "test:store:scan-report:123:application/vnd.security.vulnerability.report; version=1.1"
)

var (
	scanJobKey = job.ScanJobKey{ID: "123", MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
	scanReport = harbor.ScanReport{
		Severity:        harbor.SevHigh,
		Vulnerabilities: []harbor.VulnerabilityItem{{ID: "CVE-2013-1400", Severity: harbor.SevHigh}},
	}
)

func newTestStore(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	backend := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: backend.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = client.Close() })
	return NewStore(etc.RedisStore{Namespace: "test:store", ScanJobTTL: time.Minute}, client), backend
}

func setValue(t *testing.T, backend *miniredis.Miniredis, key string, value any) {
	t.Helper()
	data, err := encode(value)
	require.NoError(t, err)
	require.NoError(t, backend.Set(key, string(data)))
}

func TestStore_Get(t *testing.T) {
	store, backend := newTestStore(t)

	scanJob, err := store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Nil(t, scanJob)

	queued := job.ScanJob{Key: scanJobKey, Status: job.Queued}
	setValue(t, backend, jobKey, queued)
	scanJob, err = store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Equal(t, &queued, scanJob)

	setValue(t, backend, reportKey, scanReport)
	scanJob, err = store.Get(t.Context(), scanJobKey)
	require.NoError(t, err)
	assert.Equal(t, &job.ScanJob{Key: scanJobKey, Status: job.Queued, Report: scanReport}, scanJob)
}

func TestStore_GetInvalidValue(t *testing.T) {
	var bomb bytes.Buffer
	gw := gzip.NewWriter(&bomb)
	_, err := gw.Write(make([]byte, maxDecompressedSize+1))
	require.NoError(t, err)
	require.NoError(t, gw.Close())

	store, backend := newTestStore(t)
	for value, expected := range map[string]string{
		bomb.String(): "exceeds",
		"{}":          "decompressing value",
	} {
		setValue(t, backend, jobKey, job.ScanJob{Key: scanJobKey})
		require.NoError(t, backend.Set(reportKey, value))
		_, err := store.Get(t.Context(), scanJobKey)
		require.ErrorContains(t, err, "reading scan report: ")
		require.ErrorContains(t, err, expected)

		require.NoError(t, backend.Set(jobKey, value))
		_, err = store.Get(t.Context(), scanJobKey)
		require.ErrorContains(t, err, "reading scan job: ")
		require.ErrorContains(t, err, expected)
	}

	backend.SetError("LOADING")
	_, err = store.Get(t.Context(), scanJobKey)
	require.ErrorContains(t, err, "LOADING")
}
