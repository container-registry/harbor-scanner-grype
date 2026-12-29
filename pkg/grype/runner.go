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
	databaseChecked atomic.Bool
	// databaseUpdating is true while a refresh may download a database.
	databaseUpdating atomic.Bool
	// databaseUsable logs only the first time that the database can be used.
	databaseUsable sync.Once
	scannerLock    sync.Mutex
	scanner        harbor.Scanner
}

// NewRunner finds the two programs and deletes what a killed adapter has left in
// the reports directory. No other adapter may use that directory.
func NewRunner(config etc.Grype) (*Runner, error) {
	settings := []struct {
		name  string
		value *string
		check func(path string) (string, error)
	}{
		{"SCANNER_GRYPE_BINARY", &config.Binary, exec.LookPath},
		{"SCANNER_SYFT_BINARY", &config.SyftBinary, exec.LookPath},
		{"SCANNER_GRYPE_CACHE_DIR", &config.CacheDir, createDirectory},
		{"SCANNER_GRYPE_REPORTS_DIR", &config.ReportsDir, createDirectory},
	}
	for _, setting := range settings {
		path, err := setting.check(*setting.value)
		if err == nil {
			// The programs run in another directory.
			*setting.value, err = filepath.Abs(path)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", setting.name, err)
		}
	}
	if err := removeStaleWorkspaces(config.ReportsDir); err != nil {
		return nil, err
	}
	return &Runner{config: config}, nil
}

func createDirectory(path string) (string, error) {
	return path, os.MkdirAll(path, 0o700)
}
