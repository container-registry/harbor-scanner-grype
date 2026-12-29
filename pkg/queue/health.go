package queue

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
)

// healthTimeout is below the usual timeout of a readiness probe, so that a slow
// Redis server gives an error with a reason and not a probe without an answer.
const healthTimeout = 2 * time.Second

// CheckBackend returns an error if the Redis server cannot recover abandoned
// scans or renew their leases. That is the case if it has no XAUTOCLAIM command,
// or if the Redis user may not run XAUTOCLAIM or XCLAIM on the queue. Both
// commands name a consumer group that does not exist, so they change nothing,
// and Redis says so only after it has checked the permissions.
func CheckBackend(ctx context.Context, config etc.JobQueue, rdb *redis.Client) error {
	stream := streamName(config.Namespace)
	// The lease renewal runs XCLAIM, so a user without it must fail at the start.
	checks := []struct {
		command string
		run     func() error
	}{
		{"XAUTOCLAIM", func() error {
			return rdb.XAutoClaim(ctx, &redis.XAutoClaimArgs{
				Stream: stream, Group: "startup-check", Consumer: "startup-check",
				MinIdle: time.Hour, Start: "0-0", Count: 1,
			}).Err()
		}},
		{"XCLAIM", func() error {
			return rdb.XClaimJustID(ctx, &redis.XClaimArgs{
				Stream: stream, Group: "startup-check", Consumer: "startup-check",
				MinIdle: time.Hour, Messages: []string{"0-1"},
			}).Err()
		}},
	}
	for _, check := range checks {
		err := check.run()
		switch {
		case err == nil, redis.HasErrorPrefix(err, "NOGROUP"):
		case redis.HasErrorPrefix(err, "unknown command"):
			return fmt.Errorf("the scan queue needs the %s command of Redis 6.2 or a compatible server", check.command)
		default:
			return fmt.Errorf("checking the %s command of the Redis server: %w", check.command, err)
		}
	}
	return nil
}

// Healthy returns an error if the Redis server cannot deliver scans, because it
// does not answer or has lost the consumer group.
func (w *Worker) Healthy(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()

	groups, err := w.rdb.XInfoGroups(ctx, w.stream).Result()
	if err != nil {
		return fmt.Errorf("reading consumer groups of %s: %w", w.stream, err)
	}
	if !slices.ContainsFunc(groups, func(g redis.XInfoGroup) bool { return g.Name == workerGroup }) {
		return fmt.Errorf("stream %s has no consumer group %s", w.stream, workerGroup)
	}
	return nil
}

// Active returns an error if one of the consumers has stopped reading the queue.
func (w *Worker) Active() error {
	for _, c := range w.consumers {
		last := c.heartbeat.Load()
		if last == nil {
			return errors.New("worker has not reached the queue yet")
		}
		if age := time.Since(*last); age > 3*c.leaseDuration {
			return fmt.Errorf("worker last reached the queue %s ago", age.Round(time.Second))
		}
	}
	return nil
}

// beat records that the consumer reached the queue: it read the stream, or it
// renewed the lease of a long scan.
func (c *consumer) beat() {
	now := time.Now()
	c.heartbeat.Store(&now)
}
