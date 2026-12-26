package app

import (
	"context"
	"sync"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	v1 "github.com/container-registry/harbor-scanner-grype/pkg/http/api/v1"
)

// intake puts scans into the queue until the adapter stops. The check for the
// stop and the write to the queue are one step for wait. After wait has returned,
// no scan is accepted anymore.
type intake struct {
	v1.Enqueuer
	stopping func() bool
	// writing is held for reading during a write to the queue.
	writing sync.RWMutex
	// late is done once wait has given up on the writes that are still running.
	late   context.Context
	giveUp context.CancelFunc
}

func newIntake(enqueuer v1.Enqueuer, stopping func() bool) *intake {
	i := &intake{Enqueuer: enqueuer, stopping: stopping}
	i.late, i.giveUp = context.WithCancel(context.Background())
	return i
}

// Enqueue implements v1.Enqueuer.
func (i *intake) Enqueue(ctx context.Context, request harbor.ScanRequest) (string, error) {
	i.writing.RLock()
	defer i.writing.RUnlock()
	if i.stopping() {
		return "", v1.ErrStopping
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(i.late, cancel)()
	id, err := i.Enqueuer.Enqueue(ctx, request)
	if i.late.Err() != nil {
		// The workers may have stopped before the write. If it reached Redis, the
		// scan stays there for the next start, but nobody waits for it.
		return "", v1.ErrStopping
	}
	return id, err
}

// wait returns when no write to the queue is running. When ctx is done, it cancels
// the writes that are left, and Enqueue refuses their scans. Call it once the
// adapter is stopping.
func (i *intake) wait(ctx context.Context) {
	idle := make(chan struct{})
	go func() {
		i.writing.Lock()
		defer i.writing.Unlock()
		close(idle)
	}()
	select {
	case <-idle:
	case <-ctx.Done():
		i.giveUp()
	}
}
