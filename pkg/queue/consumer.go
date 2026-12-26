package queue

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
	"github.com/container-registry/harbor-scanner-grype/pkg/registry"
)

const (
	workerGroup = "scanner"
	maxAttempts = 3
)

// The job errors that Harbor shows to the user.
const (
	errorUnreadableCredential = "scan credential could not be read; start the scan again"
	errorRegistryNotAllowed   = "registry is not allowed"
	errorRetryLimit           = "scan retry limit reached after interrupted or failed attempts"
)

// Scanner runs one scan job.
type Scanner interface {
	// Scan stores the report of the job and sets its status to Finished, or to
	// Failed if a retry cannot help. The job is Pending when Scan is called,
	// and ctx carries the lease that the store requires.
	//
	// An error means that the scan was interrupted: the job stays in the queue
	// and is tried again. The error is logged, so it must not contain the
	// registry authorization of the request.
	Scan(ctx context.Context, key job.ScanJobKey, request harbor.ScanRequest) error
}

// consumer processes one delivery at a time.
type consumer struct {
	stream, name  string
	rdb           *redis.Client
	store         persistence.Store
	scanner       Scanner
	registries    etc.Registry
	encryptionKey [32]byte
	leaseDuration time.Duration
	// groupError is the last error of recoverMissingGroup.
	groupError string
	heartbeat  atomic.Pointer[time.Time]
}

// process handles one delivery under a lease. After an error the delivery stays
// pending, and a consumer claims it once it has been idle for a lease duration.
func (c *consumer) process(ctx context.Context, msg redis.XMessage) error {
	payload, _ := msg.Values["job"].(string)
	d, err := decodeDelivery(payload)
	if err != nil {
		return c.quarantine(ctx, msg.ID, quarantinedDelivery{Reason: err.Error()})
	}

	ctx, release, err := c.acquireLease(ctx, msg.ID)
	if errors.Is(err, errLeaseTaken) {
		return nil
	}
	if err != nil {
		return err
	}
	defer release()

	scanJob, err := c.store.Get(ctx, d.Key)
	if err != nil {
		return err
	}
	if scanJob == nil {
		// A queued job has no expiry, so its key was evicted or deleted.
		return c.quarantine(ctx, msg.ID, quarantinedDelivery{
			Reason: "no job for scan " + d.Key.ID, Scan: &d.Key, Artifact: &d.Request.Artifact,
		})
	}
	// A job that is already done only lacks its acknowledgement.
	if scanJob.Status != job.Finished && scanJob.Status != job.Failed {
		if err := c.scan(ctx, d, scanJob.Attempts); err != nil {
			return err
		}
	}
	return c.store.Acknowledge(ctx, d.Key, c.stream, workerGroup, msg.ID)
}

// scan runs the scanner, or fails a job that must not run.
func (c *consumer) scan(ctx context.Context, d *delivery, attempts int) error {
	if attempts >= maxAttempts {
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, errorRetryLimit)
	}
	request, err := d.openRequest(c.encryptionKey)
	if err != nil {
		slog.Error("Reading scan credential", slog.String("scan_job", d.Key.String()), slog.Any("error", err))
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, errorUnreadableCredential)
	}
	// The API checked this too, but the list can have changed since, and nothing
	// may get the credential that the current list does not allow.
	err = registry.Check(request.Registry.URL, c.registries.AllowedURLs, c.registries.InsecureAllowAny)
	if err != nil {
		slog.Error("Refusing scan", slog.String("scan_job", d.Key.String()), slog.Any("error", err))
		return c.store.UpdateStatus(ctx, d.Key, job.Failed, errorRegistryNotAllowed)
	}
	// This counts the attempt before the scan, so that a scan which crashes the
	// adapter also reaches the limit.
	if err := c.store.UpdateStatus(ctx, d.Key, job.Pending); err != nil {
		return err
	}
	if err := c.scanner.Scan(ctx, d.Key, request); err != nil {
		return fmt.Errorf("scanning: %w", err)
	}
	return ctx.Err()
}
