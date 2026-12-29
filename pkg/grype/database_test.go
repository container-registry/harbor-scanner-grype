package grype

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
)

// The documents come from Grype 0.124.0.
const (
	validStatus   = `{"schemaVersion": "v6.1.11", "built": "2026-12-25T06:20:05Z", "path": "/db/6/vulnerability.db", "valid": true}`
	missingStatus = `{"schemaVersion": "", "path": "/db/6/vulnerability.db", "valid": false, "error": "database does not exist"}`
	oldStatus     = `{"built": "2026-12-25T06:20:05Z", "valid": false, "error": "the vulnerability database was built 18 hours ago (max allowed age is 1 hour)"}`
	// Grype puts each reason on its own line.
	damagedOldStatus = `{"built": "2025-12-25T06:20:05Z", "valid": false, "error": "the vulnerability database was built 1 year ago (max allowed age is 5 days)\nbad db checksum (/db/6/vulnerability.db): \"xxh64:1\" vs \"xxh64:2\""}`
)

var testBuiltAt = time.Date(2026, 12, 25, 6, 20, 5, 0, time.UTC)

func statusRun(t *testing.T, document string, exitCode int) fakeRun {
	return fakeRun{Args: "db status", Stdout: writeFile(t, document), ExitCode: exitCode}
}

func checkRun(t *testing.T, available string) fakeRun {
	return fakeRun{Args: "db check", Stdout: writeFile(t, `{"currentDB": null, "updateAvailable": `+available+`}`), ExitCode: 100}
}

// newTestRunner returns a runner whose Grype and Syft do the given runs.
func newTestRunner(t *testing.T, runs ...fakeRun) *Runner {
	t.Helper()
	r, err := NewRunner(etc.Grype{
		Binary: newFake(t, runs...), SyftBinary: newFake(t, runs...), Timeout: time.Minute,
		CacheDir: filepath.Join(t.TempDir(), "db"), ReportsDir: filepath.Join(t.TempDir(), "reports"),
		DBMaxAge: 120 * time.Hour, DBUpdateInterval: 2 * time.Hour,
	})
	require.NoError(t, err)
	return r
}

// commands returns the arguments of all runs of a fake program.
func commands(t *testing.T, path string) []string {
	t.Helper()
	var lines []string
	for _, call := range fakeCalls(t, path) {
		lines = append(lines, strings.Join(call.Args, " "))
	}
	return lines
}

func assertNoWorkspace(t *testing.T, r *Runner) {
	t.Helper()
	entries, err := os.ReadDir(r.config.ReportsDir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestRefreshDatabase(t *testing.T) {
	status := statusRun(t, validStatus, 0)
	testCases := []struct {
		name      string
		available string
		offline   bool
		commands  []string
	}{
		{"update", "true", false, []string{"db check -o json", "db update", "db status -o json"}},
		{"current", "false", false, []string{"db check -o json", "db status -o json"}},
		{"offline", "true", true, []string{"db status -o json"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRunner(t, checkRun(t, tc.available), status, fakeRun{Args: "db update"})
			r.config.Offline = tc.offline
			_, ok := r.DatabaseBuiltAt(t.Context())
			assert.False(t, ok)

			require.NoError(t, r.refreshDatabase(t.Context()))
			assert.Equal(t, tc.commands, commands(t, r.config.Binary))
			builtAt, ok := r.DatabaseBuiltAt(t.Context())
			assert.True(t, ok)
			assert.Equal(t, testBuiltAt, builtAt)
			assertNoWorkspace(t, r)
			for _, call := range fakeCalls(t, r.config.Binary) {
				assert.Subset(t, call.Env, []string{
					"GRYPE_DB_CACHE_DIR=" + r.config.CacheDir, "GRYPE_DB_AUTO_UPDATE=false",
					"GRYPE_DB_VALIDATE_AGE=true", "GRYPE_DB_MAX_ALLOWED_BUILT_AGE=120h0m0s",
				})
			}
		})
	}
}

func TestRefreshDatabase_Failures(t *testing.T) {
	noHost := writeFile(t, "[0000] ERROR unable to check for vulnerability database update: no such host\n")
	testCases := []struct {
		name string
		runs []fakeRun
		kind ErrorKind
	}{
		{"check fails", []fakeRun{{Args: "db check", Stderr: noHost, ExitCode: 1}}, ErrorDatabase},
		{"check without an answer", []fakeRun{{Args: "db check", Stdout: writeFile(t, "{}")}}, ErrorIncompleteReport},
		{"check without output", []fakeRun{{Args: "db check"}}, ErrorIncompleteReport},
		{"update fails", []fakeRun{checkRun(t, "true"), {Args: "db update", ExitCode: 1}}, ErrorUnknown},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := newTestRunner(t, tc.runs...)
			assert.Equal(t, tc.kind, scanError(t, r.refreshDatabase(t.Context())).Kind)
			assertNoWorkspace(t, r)
		})
	}
}

// The reasons of a scan name the registry, which has no part in a download.
func TestRunDatabaseCommand_DownloadFailures(t *testing.T) {
	const prefix = "the vulnerability database cannot be downloaded: "
	for stderr, reason := range map[string]string{
		`Get "https://grype.anchore.io/databases/v6/latest.json": dial tcp: lookup grype.anchore.io: no such host`: prefix + "its host cannot be reached or does not work",
		"unexpected status code 503 Service Unavailable":                                                           prefix + "its host cannot be reached or does not work",
		"tls: failed to verify certificate: x509: certificate signed by unknown authority":                         prefix + "the TLS connection to its host failed",
		"unexpected status code 429 Too Many Requests":                                                             prefix + "its host limits the number of requests",
		"unexpected status code 403 Forbidden":                                                                     prefix + "its host refused the request",
		"unexpected status code 404 Not Found":                                                                     prefix + "its host does not have it",
		"no space left on device":                                                                                  "grype failed: no space left on device",
	} {
		t.Run(reason, func(t *testing.T) {
			r := newTestRunner(t, fakeRun{Args: "db", Stderr: writeFile(t, "[0000] ERROR "+stderr+"\n"), ExitCode: 1})
			for _, action := range []string{"check", "update"} {
				_, err := r.runDatabaseCommand(t.Context(), newTestWorkspace(t), action)
				assert.EqualError(t, err, reason)
			}
		})
	}
}

func TestRefreshDatabase_Logs(t *testing.T) {
	const (
		usable  = `level=INFO msg="The vulnerability database can be used" built=2026-12-25T06:20:05.000Z`
		updated = `level=INFO msg="Updated the vulnerability database" built=2026-12-25T06:20:05.000Z duration=`
	)
	count := func(logs *bytes.Buffer) [2]int {
		return [2]int{strings.Count(logs.String(), usable), strings.Count(logs.String(), updated)}
	}
	status := statusRun(t, validStatus, 0)

	logs := captureLogs(t)
	r := newTestRunner(t, checkRun(t, "true"), status, fakeRun{Args: "db update"})
	require.NoError(t, r.refreshDatabase(t.Context()))
	assert.Equal(t, [2]int{1, 1}, count(logs))
	// Only the first use is new, but each update is.
	require.NoError(t, r.refreshDatabase(t.Context()))
	assert.Equal(t, [2]int{1, 2}, count(logs))

	logs.Reset()
	r = newTestRunner(t, checkRun(t, "false"), status)
	require.NoError(t, r.refreshDatabase(t.Context()))
	assert.Equal(t, [2]int{1, 0}, count(logs))

	for _, runs := range [][]fakeRun{
		{checkRun(t, "true"), {Args: "db update", ExitCode: 1}},
		{checkRun(t, "true"), {Args: "db update"}, statusRun(t, oldStatus, 1)},
	} {
		logs.Reset()
		require.Error(t, newTestRunner(t, runs...).refreshDatabase(t.Context()))
		assert.Equal(t, [2]int{}, count(logs))
	}
}

func TestCheckDatabase_NotValid(t *testing.T) {
	r := newTestRunner(t, statusRun(t, missingStatus, 1))
	r.databaseBuiltAt.Store(&testBuiltAt)
	require.EqualError(t, r.checkDatabase(t.Context(), newTestWorkspace(t)), "the vulnerability database cannot be used: database does not exist")
	_, ok := r.DatabaseBuiltAt(t.Context())
	assert.False(t, ok)

	// The build time of an old database stays known, because it is the reason.
	r = newTestRunner(t, statusRun(t, oldStatus, 1))
	r.config.DBMaxAge = time.Hour
	require.EqualError(t, r.checkDatabase(t.Context(), newTestWorkspace(t)),
		"the vulnerability database cannot be used: the vulnerability database was built 18 hours ago (max allowed age is 1 hour)")
	_, ok = r.DatabaseBuiltAt(t.Context())
	assert.True(t, ok)

	for _, document := range []string{"", "{}", validStatus[:40]} {
		r = newTestRunner(t, statusRun(t, document, 0))
		require.Error(t, r.checkDatabase(t.Context(), newTestWorkspace(t)))
	}
	r = newTestRunner(t, statusRun(t, validStatus, 1))
	require.Error(t, r.checkDatabase(t.Context(), newTestWorkspace(t)))
}

// A stop can end Grype after its answer. That says nothing about the database.
func TestCheckDatabase_Canceled(t *testing.T) {
	run := statusRun(t, validStatus, 0)
	run.Hang = true
	r := newTestRunner(t, run)
	r.databaseBuiltAt.Store(&testBuiltAt)
	w := newTestWorkspace(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- r.checkDatabase(ctx, w) }()
	// The fake program writes this file after its answer.
	require.Eventually(t, func() bool { return fileExists(r.config.Binary + ".json.child") }, 10*time.Second, 5*time.Millisecond)
	cancel()
	require.Error(t, <-done)
	_, ok := r.DatabaseBuiltAt(t.Context())
	assert.True(t, ok)
}

// Without the host of the database, a database from before the start is used.
func TestUpdateDatabase_ReadsTheStateFirst(t *testing.T) {
	noHost := writeFile(t, "[0000] ERROR unable to check for vulnerability database update: no such host\n")
	for status, usable := range map[string]bool{validStatus: true, missingStatus: false} {
		t.Run(fmt.Sprint(usable), func(t *testing.T) {
			r := newTestRunner(t, statusRun(t, status, 0), fakeRun{Args: "db check", Stderr: noHost, ExitCode: 1})
			assert.False(t, r.DatabaseChecked())
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				r.UpdateDatabase(ctx)
			}()
			require.Eventually(t, func() bool { return len(commands(t, r.config.Binary)) == 3 }, 10*time.Second, 5*time.Millisecond)
			cancel()
			<-done
			assert.Equal(t, []string{"db status -o json", "db check -o json", "db status -o json"}, commands(t, r.config.Binary))
			assert.True(t, r.DatabaseChecked())
			_, ok := r.DatabaseBuiltAt(t.Context())
			assert.Equal(t, usable, ok)
		})
	}
}

// Grype also tells the build time of a database that it cannot use. Without the
// host of the database, nothing replaces such a database.
func TestUpdateDatabase_DamagedDatabase(t *testing.T) {
	builtAt := time.Now().Add(-time.Hour).Format(time.RFC3339)
	damaged := fmt.Sprintf(`{"built": %q, "valid": false, "error": "bad db checksum"}`, builtAt)
	noHost := writeFile(t, "[0000] ERROR unable to check for vulnerability database update: no such host\n")
	for name, runs := range map[string][]fakeRun{
		"not valid":        {statusRun(t, damaged, 1), {Args: "db check", Stderr: noHost, ExitCode: 1}},
		"no update":        {statusRun(t, damaged, 1), checkRun(t, "false")},
		"failed update":    {statusRun(t, missingStatus, 1), checkRun(t, "true"), {Args: "db update", ExitCode: 1}},
		"failed with data": {statusRun(t, fmt.Sprintf(`{"built": %q, "valid": true}`, builtAt), 1), {Args: "db check", Stderr: noHost, ExitCode: 1}},
		"damaged and old":  {statusRun(t, damagedOldStatus, 1), checkRun(t, "false")},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTestRunner(t, runs...)
			for look, refresh := range map[string]func(context.Context) error{
				"at the start": r.readDatabaseState, "later": r.refreshDatabase,
			} {
				// The database was fine before.
				r.databaseBuiltAt.Store(&testBuiltAt)
				require.Error(t, refresh(t.Context()), look)
				_, ok := r.DatabaseBuiltAt(t.Context())
				assert.False(t, ok, look)
			}
		})
	}
}

func TestInstallUpdate_WaitsForScans(t *testing.T) {
	r := newTestRunner(t, fakeRun{Args: "db update"})
	r.databaseLock.RLock()
	done := make(chan error)
	go func() {
		_, err := r.installUpdate(t.Context(), newTestWorkspace(t))
		done <- err
	}()
	// A reader is refused only once the updater waits for the lock.
	require.Eventually(t, func() bool {
		if r.databaseLock.TryRLock() {
			r.databaseLock.RUnlock()
			return false
		}
		return true
	}, 5*time.Second, time.Millisecond)
	assert.Empty(t, commands(t, r.config.Binary))
	r.databaseLock.RUnlock()
	require.NoError(t, <-done)
	assert.Equal(t, []string{"db update"}, commands(t, r.config.Binary))
}

// A scan that is canceled while an update runs must not wait for the update,
// and must not keep the lock.
func TestRLockDatabase_EndsWithContext(t *testing.T) {
	r := newTestRunner(t)
	r.databaseLock.Lock()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- r.rLockDatabase(ctx) }()
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("the canceled scan still waits for the update")
	}
	r.databaseLock.Unlock()

	// Both are ready: the lock is free and ctx is done. The scan gets no lock.
	require.ErrorIs(t, r.rLockDatabase(ctx), context.Canceled)
	require.True(t, r.databaseLock.TryLock(), "the lock is still held")
	r.databaseLock.Unlock()

	require.NoError(t, r.rLockDatabase(t.Context()))
	r.databaseLock.RUnlock()
}

// Exit code 100 of db check says that there is an update. Another code with a
// document is a failure.
func TestUpdateAvailable_ExitCodes(t *testing.T) {
	logs := captureLogs(t)
	r := newTestRunner(t, checkRun(t, "true"))
	available, err := r.updateAvailable(t.Context(), newTestWorkspace(t))
	require.NoError(t, err)
	assert.True(t, available)
	assert.NotContains(t, logs.String(), "Running a scanner failed")

	run := checkRun(t, "false")
	run.ExitCode = 2
	r = newTestRunner(t, run)
	_, err = r.updateAvailable(t.Context(), newTestWorkspace(t))
	require.Error(t, err)
}

// The readiness probe treats the first download as a start, not as a failure.
func TestDatabaseUpdating(t *testing.T) {
	r := newTestRunner(t, statusRun(t, missingStatus, 1), checkRun(t, "true"), fakeRun{Args: "db update", Hang: true})
	assert.False(t, r.DatabaseUpdating())
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- r.refreshDatabase(ctx) }()
	require.Eventually(t, r.DatabaseUpdating, 5*time.Second, 5*time.Millisecond)
	cancel()
	require.Error(t, <-done)
	assert.False(t, r.DatabaseUpdating())
}

func TestUpdateDatabase(t *testing.T) {
	r := newTestRunner(t, statusRun(t, validStatus, 0))
	r.config.Offline = true
	r.UpdateDatabase(t.Context())
	assert.Equal(t, []string{"db status -o json"}, commands(t, r.config.Binary))

	// Without the reports directory each refresh fails before it starts a
	// process. The time of the bubble then moves on its own.
	r.config.Offline = false
	r.config.ReportsDir = "/does/not/exist"
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		started := time.Now()
		r.UpdateDatabase(ctx)
		assert.Equal(t, time.Hour, time.Since(started))
	})
}
