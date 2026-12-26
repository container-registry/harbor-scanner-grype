package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/grype"
	v1 "github.com/container-registry/harbor-scanner-grype/pkg/http/api/v1"
)

// newOfflineRunner returns a runner whose Grype prints the database status that
// is in the returned file.
func newOfflineRunner(t *testing.T) (runner *grype.Runner, config etc.Grype, statusFile string) {
	t.Helper()
	dir := t.TempDir()
	statusFile = filepath.Join(dir, "status.json")
	program := filepath.Join(dir, "grype")
	require.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\nexec /bin/cat '"+statusFile+"'\n"), 0o700))
	config = etc.Grype{
		Binary: program, SyftBinary: program, CacheDir: filepath.Join(dir, "db"), ReportsDir: filepath.Join(dir, "reports"),
		Offline: true, DBMaxAge: 2 * time.Hour, DBUpdateInterval: 24 * time.Hour,
	}
	runner, err := grype.NewRunner(config)
	require.NoError(t, err)
	return runner, config, statusFile
}

func writeStatus(t *testing.T, path string, builtAt time.Time) {
	t.Helper()
	document := fmt.Sprintf(`{"built": %q, "valid": true}`, builtAt.Format(time.RFC3339))
	require.NoError(t, os.WriteFile(path, []byte(document), 0o600))
}

func TestReady(t *testing.T) {
	s := newTestSlot(t)
	runner, _, statusFile := newOfflineRunner(t)
	isReady := func() error { return ready(t.Context(), []*slot{s.slot}, runner, 2*time.Hour) }

	require.ErrorContains(t, isReady(), "reading consumer groups")
	s.worker.Start(t.Context())
	t.Cleanup(s.worker.Stop)
	require.Eventually(t, func() bool { return s.worker.Active() == nil }, 10*time.Second, 5*time.Millisecond)
	require.ErrorIs(t, isReady(), v1.ErrStarting)
	runner.UpdateDatabase(t.Context())
	require.ErrorContains(t, isReady(), "no usable vulnerability database")
	require.NotErrorIs(t, isReady(), v1.ErrStarting)
	writeStatus(t, statusFile, time.Now())
	runner.UpdateDatabase(t.Context())
	require.NoError(t, isReady())

	damaged := fmt.Sprintf(`{"built": %q, "valid": false, "error": "bad db checksum"}`, time.Now().Format(time.RFC3339))
	require.NoError(t, os.WriteFile(statusFile, []byte(damaged), 0o600))
	runner.UpdateDatabase(t.Context())
	require.ErrorContains(t, isReady(), "no usable vulnerability database")
}

// In offline mode, somebody else can bring the database after the start.
func TestWatchDatabase_Offline(t *testing.T) {
	runner, config, statusFile := newOfflineRunner(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go watchDatabase(ctx, runner, config)
		time.Sleep(30 * time.Second)
		_, ok := runner.DatabaseBuiltAt(ctx)
		assert.False(t, ok)

		writeStatus(t, statusFile, time.Now())
		time.Sleep(databaseRetryInterval)
		_, ok = runner.DatabaseBuiltAt(ctx)
		assert.True(t, ok)
	})
}

func TestCheckDatabaseAge(t *testing.T) {
	require.NoError(t, checkDatabaseAge(time.Now().Add(-time.Hour), true, 2*time.Hour))
	require.ErrorContains(t, checkDatabaseAge(time.Time{}, false, 2*time.Hour), "no usable vulnerability database")
	require.ErrorContains(t, checkDatabaseAge(time.Now().Add(-3*time.Hour), true, 2*time.Hour), "3h0m0s old")
}
