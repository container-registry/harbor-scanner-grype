package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/grype"
	v1 "github.com/container-registry/harbor-scanner-grype/pkg/http/api/v1"
)

// databaseRetryInterval is the time between two looks at a database that cannot
// be used.
const databaseRetryInterval = time.Minute

// ready returns an error if a scan could not run now: Redis does not deliver, a
// worker does not read the queue, or there is no usable database.
func ready(ctx context.Context, slots []*slot, runner *grype.Runner, maxAge time.Duration) error {
	// All workers read the same queue.
	if err := slots[0].worker.Healthy(ctx); err != nil {
		return err
	}
	for _, s := range slots {
		if err := s.worker.Active(); err != nil {
			return err
		}
	}
	if !runner.DatabaseChecked() {
		return fmt.Errorf("%w: it has not looked for a vulnerability database yet", v1.ErrStarting)
	}
	builtAt, ok := runner.DatabaseBuiltAt(ctx)
	if err := checkDatabaseAge(builtAt, ok, maxAge); err != nil {
		if !ok && runner.DatabaseUpdating() {
			// The first download takes minutes, and Harbor asks every few seconds.
			return fmt.Errorf("%w: %w", v1.ErrStarting, err)
		}
		return err
	}
	return nil
}

func checkDatabaseAge(builtAt time.Time, ok bool, maxAge time.Duration) error {
	if !ok {
		return errors.New("there is no usable vulnerability database")
	}
	if age := time.Since(builtAt); age > maxAge {
		return fmt.Errorf("the vulnerability database is %s old, the limit is %s", age.Round(time.Minute), maxAge)
	}
	return nil
}

// watchDatabase keeps the database current until ctx is done. In offline mode
// it reads the state of the database again and again, because somebody else
// replaces the files.
func watchDatabase(ctx context.Context, runner *grype.Runner, config etc.Grype) {
	for {
		runner.UpdateDatabase(ctx) // Returns before the end of ctx only in offline mode.
		wait := config.DBUpdateInterval
		builtAt, ok := runner.DatabaseBuiltAt(ctx)
		if checkDatabaseAge(builtAt, ok, config.DBMaxAge) != nil {
			wait = databaseRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
