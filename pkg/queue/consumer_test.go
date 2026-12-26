package queue

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
)

// testRegistries allows the registry of the test request.
var testRegistries = etc.Registry{AllowedURLs: []string{"https://core.harbor.domain:443"}}

type scanFunc func(context.Context, job.ScanJobKey, harbor.ScanRequest) error

func (f scanFunc) Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error {
	return f(ctx, key, request)
}

func (q testQueue) requireJob(t *testing.T, key job.ScanJobKey, status job.ScanJobStatus, message string) {
	t.Helper()
	scanJob, err := q.store.Get(t.Context(), key)
	require.NoError(t, err)
	require.NotNil(t, scanJob)
	require.Equal(t, status, scanJob.Status)
	require.Equal(t, message, scanJob.Error)
}

func TestConsumer_ScansAndAcknowledges(t *testing.T) {
	logs := captureLogs(t)
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	c.scanner = scanFunc(func(ctx context.Context, scanned job.ScanJobKey, request harbor.ScanRequest) error {
		assert.Equal(t, key, scanned)
		assert.Equal(t, testRequest(), request)
		q.requireJob(t, key, job.Pending, "")
		return q.store.UpdateStatus(ctx, key, job.Finished)
	})

	require.NoError(t, c.process(t.Context(), q.receive(t, c)))
	q.requireJob(t, key, job.Finished, "")
	q.requirePending(t, 0)
	assert.NotContains(t, logs.String(), credential)
}

// None of these jobs may run, so the consumer has no scanner and would panic.
func TestConsumer_FailsWithoutScanning(t *testing.T) {
	const unreadable = "scan credential could not be read; start the scan again"
	anyRegistry := etc.Registry{InsecureAllowAny: true}
	tests := map[string]struct {
		key        [32]byte
		registries etc.Registry
		from, to   string // A change of the entry in Redis.
		expected   string
	}{
		"wrong key":            {key: [32]byte{9}, registries: anyRegistry, expected: unreadable},
		"changed registry":     {testKey, anyRegistry, "core.harbor.domain", "attacker.example.com", unreadable},
		"changed repository":   {testKey, anyRegistry, "library/mongo", "library/redis", unreadable},
		"changed digest":       {testKey, anyRegistry, "sha256:917f5b7f", "sha256:917f5b7e", unreadable},
		"registry not allowed": {key: testKey, registries: etc.Registry{AllowedURLs: []string{"https://new.harbor.domain:443"}}, expected: "registry is not allowed"},
		"no allowed registry":  {key: testKey, expected: "registry is not allowed"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			logs := captureLogs(t)
			q := newTestQueue(t)
			key := q.enqueue(t)
			if tt.from != "" {
				q.changeEntry(t, tt.from, tt.to)
			}
			c := q.consumer()
			c.encryptionKey, c.registries = tt.key, tt.registries

			require.NoError(t, c.process(t.Context(), q.receive(t, c)))
			q.requireJob(t, key, job.Failed, tt.expected)
			q.requirePending(t, 0)
			assert.Contains(t, logs.String(), "level=ERROR")
			assert.NotContains(t, logs.String(), credential)
		})
	}
}

// changeEntry replaces text in the only entry of the stream.
func (q testQueue) changeEntry(t *testing.T, from, to string) {
	t.Helper()
	entries, err := q.backend.Stream(testStream)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	payload := entries[0].Values[1]
	require.Equal(t, 1, strings.Count(payload, from))
	require.NoError(t, q.rdb.XDel(t.Context(), testStream, entries[0].ID).Err())
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", strings.Replace(payload, from, to, 1)},
	}).Err())
}

func TestConsumer_GivesUpAfterThreeAttempts(t *testing.T) {
	for name, result := range map[string]error{"error": errors.New("interrupted"), "no final status": nil} {
		t.Run(name, func(t *testing.T) {
			q := newTestQueue(t)
			key := q.enqueue(t)
			calls := 0
			c := q.consumer()
			c.scanner = scanFunc(func(context.Context, job.ScanJobKey, harbor.ScanRequest) error {
				calls++
				return result
			})
			msg := q.receive(t, c)
			for range 3 {
				require.Error(t, c.process(t.Context(), msg))
				q.requireJob(t, key, job.Pending, "")
				q.requirePending(t, 1)
			}
			require.NoError(t, c.process(t.Context(), msg))
			assert.Equal(t, 3, calls)
			q.requireJob(t, key, job.Failed, errorRetryLimit)
			q.requirePending(t, 0)
		})
	}
}

func TestConsumer_DoesNotRepeatAFinishedScan(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	c.scanner = scanFunc(func(ctx context.Context, key job.ScanJobKey, _ harbor.ScanRequest) error {
		require.NoError(t, q.store.UpdateStatus(ctx, key, job.Finished))
		return errors.New("stopped before the acknowledgement")
	})
	msg := q.receive(t, c)
	require.Error(t, c.process(t.Context(), msg))
	q.requirePending(t, 1)

	c.scanner = nil
	require.NoError(t, c.process(t.Context(), msg))
	q.requireJob(t, key, job.Finished, "")
	q.requirePending(t, 0)
}

func TestConsumer_LeavesTheDeliveryOfAnotherConsumer(t *testing.T) {
	q := newTestQueue(t)
	key := q.enqueue(t)
	c := q.consumer()
	msg := q.receive(t, c)
	_, release, err := q.consumer().acquireLease(t.Context(), msg.ID)
	require.NoError(t, err)
	defer release()

	require.NoError(t, c.process(t.Context(), msg))
	q.requireJob(t, key, job.Queued, "")
	q.requirePending(t, 1)
}

func TestConsumer_QuarantinesWhatItCannotProcess(t *testing.T) {
	q := newTestQueue(t)
	c := q.consumer()
	require.NoError(t, q.rdb.XAdd(t.Context(), &redis.XAddArgs{
		Stream: testStream, Values: []string{"job", "broken"},
	}).Err())
	broken := q.receive(t, c)
	key := q.enqueue(t)
	q.backend.Del("test:store:scan-job:" + key.String())
	orphan := q.receive(t, c)

	for _, tt := range []struct {
		msg    redis.XMessage
		reason string
	}{{broken, "undecodable payload"}, {orphan, "no job for scan " + key.ID}} {
		require.NoError(t, c.process(t.Context(), tt.msg))
		value := q.backend.HGet(testQuarantine, tt.msg.ID)
		var record quarantinedDelivery
		require.NoError(t, json.Unmarshal([]byte(value), &record))
		assert.Equal(t, tt.reason, record.Reason)
		assert.NotContains(t, value, credential)
	}
	q.requirePending(t, 0)
}
