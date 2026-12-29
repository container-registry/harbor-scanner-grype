package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	redisstore "github.com/container-registry/harbor-scanner-grype/pkg/persistence/redis"
	"github.com/container-registry/harbor-scanner-grype/pkg/queue"
)

const testStream = "test:queue:stream:v1:scan_artifact"

var (
	testKey    = [32]byte{1}
	testConfig = etc.Config{
		Registry:   etc.Registry{AllowedURLs: []string{"https://core:443"}},
		RedisStore: etc.RedisStore{Namespace: "test:store", ScanJobTTL: time.Minute},
		JobQueue:   etc.JobQueue{Namespace: "test:queue", WorkerConcurrency: 4},
	}
)

type scanFunc func(ctx context.Context, key job.ScanJobKey) error

func (f scanFunc) Scan(ctx context.Context, key job.ScanJobKey, _ harbor.ScanRequest) error {
	return f(ctx, key)
}

// testSlot is a slot on an in-memory Redis server, with a scanner that reports
// each start and then waits for a result.
type testSlot struct {
	*slot
	rdb     *redis.Client
	started chan job.ScanJobKey
	result  chan error
}

func newTestSlot(t *testing.T) testSlot {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	store := redisstore.NewStore(testConfig.RedisStore, rdb)
	s := testSlot{rdb: rdb, started: make(chan job.ScanJobKey, 10), result: make(chan error)}
	s.slot = newSlot(testConfig, rdb, store, scanFunc(func(ctx context.Context, key job.ScanJobKey) error {
		s.started <- key
		select {
		case err := <-s.result:
			if err != nil {
				return err
			}
			return store.UpdateStatus(ctx, key, job.Finished)
		case <-ctx.Done():
			return ctx.Err()
		}
	}), testKey)
	return s
}

func (s testSlot) enqueue(t *testing.T) job.ScanJobKey {
	t.Helper()
	id, err := queue.NewEnqueuer(testConfig.JobQueue, s.Store, testKey).Enqueue(t.Context(), harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://core", Authorization: "Basic cm9ib3Q6czNjcmV0"},
		Artifact: harbor.Artifact{Repository: "library/mongo", Digest: "sha256:917f5b7f"},
		Capabilities: []harbor.Capability{{
			Type:              harbor.CapabilityTypeVulnerability,
			ProducesMIMETypes: []harbor.MIMEType{harbor.MimeTypeSecurityVulnerabilityReport},
		}},
	})
	require.NoError(t, err)
	return job.ScanJobKey{ID: id, MIMEType: harbor.MimeTypeSecurityVulnerabilityReport}
}

func (s testSlot) job(t *testing.T, key job.ScanJobKey) *job.ScanJob {
	t.Helper()
	scanJob, err := s.Get(t.Context(), key)
	require.NoError(t, err)
	require.NotNil(t, scanJob)
	return scanJob
}

func (s testSlot) queued(t *testing.T) int64 {
	t.Helper()
	length, err := s.rdb.XLen(t.Context(), testStream).Result()
	require.NoError(t, err)
	return length
}

// stopAsync returns a channel that is closed when stop returns.
func (s testSlot) stopAsync(ctx context.Context) chan struct{} {
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		s.stop(ctx)
	}()
	return stopped
}

func receive[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case value := <-c:
		return value
	case <-time.After(10 * time.Second):
		t.Fatal("timed out")
		panic("unreachable")
	}
}

func TestSlot_StopLetsTheRunningScanFinish(t *testing.T) {
	s := newTestSlot(t)
	s.worker.Start(t.Context())
	first := s.enqueue(t)
	assert.Equal(t, first, receive(t, s.started))
	second := s.enqueue(t)

	stopped := s.stopAsync(t.Context())
	time.Sleep(50 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("stop did not wait for the scan")
	default:
	}
	s.result <- nil
	receive(t, stopped)

	assert.Equal(t, job.Finished, s.job(t, first).Status)
	assert.WithinDuration(t, time.Now(), lastScan([]*slot{{}, s.slot, {}}), 10*time.Second)
	assert.Equal(t, int64(1), s.queued(t), "the finished scan is acknowledged, the other one is not")
	assert.NotEqual(t, job.Finished, s.job(t, second).Status)
	assert.Empty(t, s.started, "no scan starts after stop")
}

func TestSlot_StopCancelsAScanThatTakesTooLong(t *testing.T) {
	s := newTestSlot(t)
	s.worker.Start(t.Context())
	key := s.enqueue(t)
	receive(t, s.started)

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	receive(t, s.stopAsync(ctx))
	assert.Equal(t, job.Pending, s.job(t, key).Status)
	assert.Equal(t, int64(1), s.queued(t), "the scan stays in the queue")
	assert.Zero(t, lastScan([]*slot{s.slot}), "there is no report to wait for")
}

func TestSlot_StopWithoutAScan(t *testing.T) {
	// Stopping must not wait after a scan that worked or one that did not.
	for name, result := range map[string]error{"finished": nil, "interrupted": errors.New("registry unreachable")} {
		t.Run(name, func(t *testing.T) {
			s := newTestSlot(t)
			s.worker.Start(t.Context())
			s.enqueue(t)
			receive(t, s.started)
			s.result <- result
			require.Eventually(t, func() bool { return len(s.free) == 1 }, 10*time.Second, 5*time.Millisecond)
			receive(t, s.stopAsync(t.Context()))
		})
	}
}
