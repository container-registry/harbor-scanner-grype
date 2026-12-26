// Package redis stores scan jobs and their reports in Redis.
package redis

import (
	"context"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/job"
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

func (s *Store) keyForScanJob(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-job:%s", s.cfg.Namespace, key)
}

func (s *Store) keyForScanReport(key job.ScanJobKey) string {
	return fmt.Sprintf("%s:scan-report:%s", s.cfg.Namespace, key)
}
