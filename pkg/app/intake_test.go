package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	v1 "github.com/container-registry/harbor-scanner-grype/pkg/http/api/v1"
)

type enqueueFunc func(context.Context) string

func (f enqueueFunc) Enqueue(ctx context.Context, _ harbor.ScanRequest) (string, error) {
	return f(ctx), nil
}

// result is what Harbor gets for a scan request.
type result struct {
	id  string
	err error
}

// startIntake returns an intake that is stopping while it still queues a scan
// with enqueue.
func startIntake(t *testing.T, enqueue enqueueFunc) (*intake, <-chan result) {
	t.Helper()
	var stopping atomic.Bool
	started := make(chan struct{})
	i := newIntake(enqueueFunc(func(ctx context.Context) string {
		close(started) // A second call would panic.
		return enqueue(ctx)
	}), stopping.Load)
	answer := make(chan result, 1)
	go func() {
		id, err := i.Enqueue(t.Context(), harbor.ScanRequest{})
		answer <- result{id, err}
	}()
	receive(t, started)
	stopping.Store(true)
	return i, answer
}

func TestIntake_WaitsForAScanThatIsBeingQueued(t *testing.T) {
	finish := make(chan struct{})
	i, answer := startIntake(t, func(context.Context) string {
		<-finish
		return "job-1"
	})
	waiting, returned := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(returned)
		close(waiting)
		i.wait(t.Context())
	}()
	receive(t, waiting)
	select {
	case <-returned:
		t.Error("wait did not wait for the scan")
	case <-time.After(50 * time.Millisecond):
	}

	close(finish)
	receive(t, returned)
	assert.Equal(t, result{id: "job-1"}, receive(t, answer))
	_, err := i.Enqueue(t.Context(), harbor.ScanRequest{})
	require.ErrorIs(t, err, v1.ErrStopping)
}

// A Redis server that does not answer must not hold up the stop. No worker is
// left after it, so Harbor must not get the ID of a scan that is queued later.
func TestIntake_RefusesAScanThatIsQueuedTooLate(t *testing.T) {
	canceled := make(chan struct{})
	i, answer := startIntake(t, func(ctx context.Context) string {
		<-ctx.Done()
		close(canceled)
		return "job-1" // The server can have done the write anyway.
	})
	stop, cancel := context.WithCancel(t.Context())
	cancel()
	i.wait(stop)
	receive(t, canceled)
	require.ErrorIs(t, receive(t, answer).err, v1.ErrStopping)
}
