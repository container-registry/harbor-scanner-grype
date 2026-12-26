// Package redis stores scan jobs and their reports in Redis.
package redis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
)

// The scripts check the lease and write in one step, so that a worker which has
// lost its job cannot overwrite the work of the next one. Jobs and reports have
// no expiry until the delivery is acknowledged.
//
// The keys are the job, its report and the lock of the lease. The arguments are
// the new value and the token of the lease.
var (
	updateJobScript = redis.NewScript(`
		if redis.call('GET', KEYS[3]) ~= ARGV[2] then return -1 end
		if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
		redis.call('SET', KEYS[1], ARGV[1])
		redis.call('PERSIST', KEYS[2])
		return 1`)

	updateReportScript = redis.NewScript(`
		if redis.call('GET', KEYS[3]) ~= ARGV[2] then return -1 end
		if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
		redis.call('SET', KEYS[2], ARGV[1])
		redis.call('PERSIST', KEYS[1])
		return 1`)
)

// Store keeps each job and its report under separate keys, so that a status
// change does not rewrite the report. The values are gzipped JSON.
type Store struct {
	cfg etc.RedisStore
	rdb *redis.Client
}

// NewStore returns a store that keeps its keys in the namespace of cfg.
func NewStore(cfg etc.RedisStore, rdb *redis.Client) *Store {
	return &Store{cfg: cfg, rdb: rdb}
}

// Get returns the job with its report, or nil if there is no such job.
func (s *Store) Get(ctx context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	scanJob, err := s.getJob(ctx, key)
	if scanJob == nil || err != nil {
		return nil, err
	}

	var report harbor.ScanReport
	found, err := s.read(ctx, s.keyForScanReport(key), &report)
	if err != nil {
		return nil, fmt.Errorf("reading scan report: %w", err)
	}
	if found {
		scanJob.Report = report
	}
	return scanJob, nil
}

// getJob returns the job without its report, or nil if there is no such job.
func (s *Store) getJob(ctx context.Context, key job.ScanJobKey) (*job.ScanJob, error) {
	var scanJob job.ScanJob
	found, err := s.read(ctx, s.keyForScanJob(key), &scanJob)
	if err != nil {
		return nil, fmt.Errorf("reading scan job: %w", err)
	}
	if !found {
		return nil, nil
	}
	return &scanJob, nil
}

// read decodes the value of a key into target and reports whether it exists.
func (s *Store) read(ctx context.Context, key string, target any) (bool, error) {
	value, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, decode(value, target)
}

// UpdateStatus sets the job status and replaces the job error with the first
// message, if any. A change to Pending counts as an attempt.
func (s *Store) UpdateStatus(ctx context.Context, key job.ScanJobKey, newStatus job.ScanJobStatus, messages ...string) error {
	slog.Debug("Updating scan job status", slog.String("scan_job", key.String()),
		slog.String("new_status", newStatus.String()))

	scanJob, err := s.getJob(ctx, key)
	if err != nil {
		return err
	}
	if scanJob == nil {
		return missingJob(key)
	}

	scanJob.Status = newStatus
	scanJob.Error = ""
	if len(messages) > 0 {
		scanJob.Error = messages[0]
	}
	switch newStatus {
	case job.Pending:
		scanJob.Attempts++
	case job.Finished:
		scanJob.FinishedAt = time.Now()
	}

	if err := s.update(ctx, updateJobScript, key, scanJob); err != nil {
		return fmt.Errorf("updating scan job: %w", err)
	}
	return nil
}

// UpdateReport stores the report of an existing job.
func (s *Store) UpdateReport(ctx context.Context, key job.ScanJobKey, report harbor.ScanReport) error {
	slog.Debug("Updating scan report", slog.String("scan_job", key.String()))

	if err := s.update(ctx, updateReportScript, key, report); err != nil {
		return fmt.Errorf("updating scan report: %w", err)
	}
	return nil
}

// update writes value with one of the update scripts.
func (s *Store) update(ctx context.Context, script *redis.Script, key job.ScanJobKey, value any) error {
	lease := persistence.JobLease(ctx)
	if lease.Key == "" || lease.Token == "" {
		return errNoLease
	}
	data, err := encode(value)
	if err != nil {
		return err
	}

	applied, err := script.Run(ctx, s.rdb,
		[]string{s.keyForScanJob(key), s.keyForScanReport(key), lease.Key}, data, lease.Token).Int()
	if err != nil {
		return err
	}
	switch applied {
	case 1:
		return nil
	case 0:
		return missingJob(key)
	default:
		return errLeaseLost
	}
}

var (
	errNoLease   = errors.New("the context carries no scan job lease")
	errLeaseLost = errors.New("scan job lease lost")
)

func missingJob(key job.ScanJobKey) error {
	return fmt.Errorf("scan job (%s) not found", key)
}

func (s *Store) keyForScanJob(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-job:%s", s.cfg.Namespace, key)
}

func (s *Store) keyForScanReport(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-report:%s", s.cfg.Namespace, key)
}
