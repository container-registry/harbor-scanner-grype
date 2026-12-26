package grype

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// Runner scans images with Syft and Grype.
type Runner struct {
	config etc.Grype
	// databaseLock is held for reading by scans and for writing by an update.
	databaseLock    sync.RWMutex
	databaseBuiltAt atomic.Pointer[time.Time]
	scannerLock     sync.Mutex
	scanner         harbor.Scanner
}

// NewRunner finds the two programs and deletes what a killed adapter has left in
// the reports directory. No other adapter may use that directory.
func NewRunner(config etc.Grype) (*Runner, error) {
	for _, binary := range []*string{&config.Binary, &config.SyftBinary} {
		path, err := exec.LookPath(*binary)
		if err != nil {
			return nil, fmt.Errorf("looking for a scanner program: %w", err)
		}
		*binary = path
	}
	// The programs run in another directory.
	for _, path := range []*string{&config.Binary, &config.SyftBinary, &config.CacheDir, &config.ReportsDir} {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			return nil, err
		}
		*path = absolute
	}
	for _, path := range []string{config.CacheDir, config.ReportsDir} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return nil, fmt.Errorf("creating a directory of the scanner: %w", err)
		}
	}
	if err := removeStaleWorkspaces(config.ReportsDir); err != nil {
		return nil, err
	}
	return &Runner{config: config}, nil
}
