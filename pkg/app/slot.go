package app

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
	"github.com/container-registry/harbor-scanner-grype/pkg/queue"
)

// slot is a queue worker for one scan at a time that can stop between two scans.
// It stands between the worker and its scanner and store, to know when a scan is
// running.
type slot struct {
	persistence.Store
	scanner queue.Scanner
	worker  *queue.Worker
	// free holds a value while no scan is running.
	free chan struct{}
	// scanning belongs to the only consumer of the worker. It is true from the
	// start of a scan until its delivery is acknowledged or stays in the queue.
	scanning bool
	// ended is when the last scan got its final status. Read it only after stop.
	ended time.Time
}

func newSlot(config etc.Config, rdb *redis.Client, store persistence.Store, scanner queue.Scanner, encryptionKey [32]byte) *slot {
	s := &slot{Store: store, scanner: scanner, free: make(chan struct{}, 1)}
	s.free <- struct{}{}
	config.JobQueue.WorkerConcurrency = 1
	s.worker = queue.NewWorker(config.JobQueue, config.Registry, rdb, s, s, encryptionKey)
	return s
}

// Scan implements queue.Scanner. After stop has begun, it starts no scan.
func (s *slot) Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error {
	if !s.scanning {
		select {
		case <-s.free:
			s.scanning = true
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	err := s.scanner.Scan(ctx, key, request)
	if err != nil || ctx.Err() != nil {
		// The worker acknowledges only a scan that was not interrupted.
		s.release()
	}
	return err
}

// Acknowledge implements persistence.Store.
func (s *slot) Acknowledge(ctx context.Context, key job.ScanJobKey, stream, group, deliveryID string) error {
	defer s.release()
	s.ended = time.Now()
	return s.Store.Acknowledge(ctx, key, stream, group, deliveryID)
}

func (s *slot) release() {
	if s.scanning {
		s.scanning = false
		s.free <- struct{}{}
	}
}

// stop lets a running scan finish until ctx is done and then stops the worker. A
// scan that is still running is canceled and stays in the queue.
func (s *slot) stop(ctx context.Context) {
	select {
	case <-s.free:
	case <-ctx.Done():
	}
	s.worker.Stop()
}
