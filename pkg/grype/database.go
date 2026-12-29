package grype

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"time"
)

const (
	// databaseTimeout bounds one command, also an update, during which no scan
	// runs.
	databaseTimeout       = 15 * time.Minute
	databaseRetryInterval = 5 * time.Minute
	// updateAvailableExitCode is the exit code of db check if a newer database exists.
	updateAvailableExitCode = 100
)

// onlyTooOld matches the error of Grype for a database whose only fault is its
// age. Grype puts each further fault on its own line. If the text changes, an old
// database counts as damaged, which also makes the adapter not ready.
var onlyTooOld = regexp.MustCompile(`^the vulnerability database was built .* \(max allowed age is .*\)$`)

// DatabaseBuiltAt returns the build time of the vulnerability database, or false
// if there is none or it is damaged. The database can be too old. This starts no
// process, because Harbor asks often.
func (r *Runner) DatabaseBuiltAt(context.Context) (time.Time, bool) {
	if builtAt := r.databaseBuiltAt.Load(); builtAt != nil {
		return *builtAt, true
	}
	return time.Time{}, false
}

// DatabaseChecked reports whether UpdateDatabase has looked for a database yet.
// Until then, DatabaseBuiltAt does not mean that there is none.
func (r *Runner) DatabaseChecked() bool { return r.databaseChecked.Load() }

// DatabaseUpdating reports whether the adapter is looking for a newer database
// or downloading one. Without a database, the first download is then the reason.
func (r *Runner) DatabaseUpdating() bool { return r.databaseUpdating.Load() }

// UpdateDatabase keeps the vulnerability database current until ctx ends. It
// updates at once and then at each interval. In offline mode it only reads the
// state of the database and returns.
func (r *Runner) UpdateDatabase(ctx context.Context) {
	if !r.config.Offline {
		// A database from before the start can be used while the update runs, and
		// also if the update fails.
		if err := r.readDatabaseState(ctx); err != nil && ctx.Err() == nil {
			slog.Info("There is no usable vulnerability database at the start", slog.String("err", err.Error()))
		}
		r.databaseChecked.Store(true)
	}
	for {
		wait := r.config.DBUpdateInterval
		err := r.refreshDatabase(ctx)
		r.databaseChecked.Store(true)
		if err != nil && ctx.Err() == nil {
			slog.Warn("Refreshing the vulnerability database failed", slog.String("err", err.Error()))
			wait = min(wait, databaseRetryInterval)
		}
		if r.config.Offline {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (r *Runner) readDatabaseState(ctx context.Context) error {
	w, err := newWorkspace(r.config.ReportsDir)
	if err != nil {
		return err
	}
	defer w.remove()
	return r.checkDatabase(ctx, w)
}

func (r *Runner) refreshDatabase(ctx context.Context) error {
	w, err := newWorkspace(r.config.ReportsDir)
	if err != nil {
		return err
	}
	defer w.remove()

	var updated bool
	var duration time.Duration
	if !r.config.Offline {
		r.databaseUpdating.Store(true)
		defer r.databaseUpdating.Store(false)
		if updated, duration, err = r.update(ctx, w); err != nil {
			// The database can be damaged since the last look, or gone after an
			// update that failed.
			_ = r.checkDatabase(ctx, w)
			return err
		}
	}
	if err := r.checkDatabase(ctx, w); err != nil {
		return err
	}
	if updated {
		builtAt, _ := r.DatabaseBuiltAt(ctx)
		slog.Info("Updated the vulnerability database", slog.Time("built", builtAt), slog.Duration("duration", duration))
	}
	return nil
}

// update installs a newer database if there is one.
func (r *Runner) update(ctx context.Context, w *workspace) (updated bool, duration time.Duration, err error) {
	available, err := r.updateAvailable(ctx, w)
	if err != nil || !available {
		return false, 0, err
	}
	duration, err = r.installUpdate(ctx, w)
	return err == nil, duration, err
}

// databaseEnviron returns the settings of Grype for each run. Without them, any
// run could start an update.
func (r *Runner) databaseEnviron() []string {
	return []string{
		"GRYPE_DB_CACHE_DIR=" + r.config.CacheDir,
		"GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_DB_VALIDATE_AGE=true",
		"GRYPE_DB_MAX_ALLOWED_BUILT_AGE=" + r.config.DBMaxAge.String(),
	}
}

// checkDatabase returns an error if the database is missing or too old.
func (r *Runner) checkDatabase(ctx context.Context, w *workspace) error {
	var status struct {
		Built time.Time
		Valid bool
		Error string
	}
	runErr, err := r.queryDatabase(ctx, w, "status", &status)
	if err != nil {
		return err
	}
	if runErr != nil && ctx.Err() != nil {
		// Grype was stopped, which says nothing about the database.
		return runErr
	}
	// Grype also tells the build time of a damaged database. Only one that is just
	// too old may keep it, because the readiness check compares the age itself.
	usable := status.Valid && runErr == nil
	if status.Built.IsZero() || !usable && !onlyTooOld.MatchString(status.Error) {
		r.databaseBuiltAt.Store(nil)
	} else {
		r.databaseBuiltAt.Store(&status.Built)
	}
	if !status.Valid {
		return &ScanError{ErrorDatabase, "the vulnerability database cannot be used: " + truncate(status.Error, maxDetail)}
	}
	if runErr != nil {
		return runErr
	}
	r.databaseUsable.Do(func() {
		slog.Info("The vulnerability database can be used", slog.Time("built", status.Built))
	})
	return nil
}

func (r *Runner) updateAvailable(ctx context.Context, w *workspace) (bool, error) {
	var check struct{ UpdateAvailable *bool }
	runErr, err := r.queryDatabase(ctx, w, "check", &check)
	if err != nil {
		return false, err
	}
	if runErr != nil {
		return false, runErr
	}
	if check.UpdateAvailable == nil {
		return false, incompleteReport("grype", errors.New("no updateAvailable"))
	}
	return *check.UpdateAvailable, nil
}

// queryDatabase runs a command that prints a small JSON document and decodes it
// into result. Grype can print the document and still end with an exit code,
// which is then returned as runErr.
func (r *Runner) queryDatabase(ctx context.Context, w *workspace, action string, result any) (runErr, err error) {
	out, runErr := r.runDatabaseCommand(ctx, w, action, "-o", "json")
	content, err := os.ReadFile(out.stdout)
	if err == nil {
		err = json.Unmarshal(content, result)
	}
	if err == nil {
		return runErr, nil
	}
	if runErr != nil {
		return nil, runErr
	}
	return nil, incompleteReport("grype", err)
}

// installUpdate waits for the running scans to end. New ones wait for it. The
// returned duration does not include the wait.
func (r *Runner) installUpdate(ctx context.Context, w *workspace) (time.Duration, error) {
	r.databaseLock.Lock()
	defer r.databaseLock.Unlock()
	slog.Info("Updating the vulnerability database")
	started := time.Now()
	_, err := r.runDatabaseCommand(ctx, w, "update")
	return time.Since(started).Round(time.Millisecond), err
}

func (r *Runner) runDatabaseCommand(ctx context.Context, w *workspace, action string, args ...string) (output, error) {
	ctx, cancel := context.WithTimeout(ctx, databaseTimeout)
	defer cancel()
	out, err := w.run(ctx, command{
		name:   "db-" + action,
		binary: r.config.Binary,
		args:   append([]string{"db", action}, args...),
		env:    r.databaseEnviron(),
	})
	// The exit code of a check is 100 if there is an update. That is an answer.
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok && action == "check" && exitErr.ExitCode() == updateAvailableExitCode {
		return out, nil
	}
	if err != nil {
		return out, downloadFailure(failure(ctx, "grype", out, err, credentials{}))
	}
	return out, nil
}

// downloadFailure replaces a reason that is about the registry of a scan. A
// database command only talks to the host of the database.
func downloadFailure(err error) error {
	scanErr, ok := errors.AsType[*ScanError](err)
	if !ok {
		return err
	}
	var reason string
	switch scanErr.Kind {
	case ErrorRegistryUnreachable:
		reason = "its host cannot be reached or does not work"
	case ErrorTLS:
		reason = "the TLS connection to its host failed"
	case ErrorRateLimited:
		reason = "its host limits the number of requests"
	case ErrorUnauthorized:
		reason = "its host refused the request"
	case ErrorImageNotFound:
		reason = "its host does not have it"
	default:
		return err
	}
	return &ScanError{ErrorDatabase, "the vulnerability database cannot be downloaded: " + reason}
}
