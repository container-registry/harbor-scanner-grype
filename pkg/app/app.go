// Package app assembles the parts of the adapter and runs them.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/grype"
	"github.com/container-registry/harbor-scanner-grype/pkg/http/api"
	v1 "github.com/container-registry/harbor-scanner-grype/pkg/http/api/v1"
	redisstore "github.com/container-registry/harbor-scanner-grype/pkg/persistence/redis"
	"github.com/container-registry/harbor-scanner-grype/pkg/queue"
	"github.com/container-registry/harbor-scanner-grype/pkg/redisx"
)

const (
	startTimeout = 30 * time.Second
	// The two stop timeouts together are below the 30 seconds that Kubernetes
	// gives a pod by default.
	requestTimeout = 5 * time.Second
	scanTimeout    = 20 * time.Second
)

// Run runs the adapter until ctx is done, and then lets running requests and
// scans finish for a limited time. An error means that it could not start or
// could not serve. The config must come from etc.GetConfig.
func Run(ctx context.Context, config etc.Config, build etc.BuildInfo) error {
	// The secrets in the config print as "[redacted]".
	slog.Info("Starting the adapter", slog.String("version", build.Version), slog.String("config", fmt.Sprintf("%+v", config)))

	rdb, err := redisx.NewClient(config.RedisPool)
	if err != nil {
		return fmt.Errorf("SCANNER_REDIS_URL: %w", err)
	}
	defer func() { _ = rdb.Close() }()
	runner, err := grype.NewRunner(config.Grype)
	if err != nil {
		return err
	}
	slots, server, err := assemble(ctx, config, build, rdb, runner)
	if err != nil {
		return err
	}

	background, stopBackground := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer running.Wait()
	defer stopBackground()
	running.Go(func() { api.WarnInsecureSettings(background, config) })
	running.Go(func() { watchDatabase(background, runner, config.Grype) })
	for _, s := range slots {
		// The end of ctx must not cancel a running scan.
		s.worker.Start(context.WithoutCancel(ctx))
	}

	served := make(chan error, 1)
	go func() { served <- server.ListenAndServe() }()
	select {
	case err := <-served:
		stopSlots(slots, 0)
		return fmt.Errorf("serving the API: %w", err)
	case <-ctx.Done():
	}

	slog.Info("Stopping the adapter")
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancel()
	if err := server.Shutdown(shutdown); err != nil {
		slog.Warn("Some requests did not finish", slog.String("err", err.Error()))
	}
	stopSlots(slots, scanTimeout)
	return nil
}

// assemble checks what the adapter needs and connects its parts. It starts
// nothing that keeps running.
func assemble(ctx context.Context, config etc.Config, build etc.BuildInfo, rdb *redis.Client, runner *grype.Runner) ([]*slot, *api.Server, error) {
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := queue.CheckBackend(ctx, rdb); err != nil {
		return nil, nil, err
	}
	scanner, err := runner.Scanner(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("asking Grype for its version: %w", err)
	}

	encryptionKey := [32]byte([]byte(config.StoreEncryption.Key))
	store := redisstore.NewStore(config.RedisStore, rdb)
	var slots []*slot
	for range config.JobQueue.WorkerConcurrency {
		slots = append(slots, newSlot(config, rdb, store, grype.NewJobScanner(runner, store), encryptionKey))
	}

	handler, err := v1.NewHandler(v1.Options{
		BuildInfo: build,
		Scanner:   scanner,
		Auth:      config.API.Auth,
		Registry:  config.Registry,
		Refusals:  api.NewRefusalLog(),
		Ready: func(ctx context.Context) error {
			return ready(ctx, slots, runner, config.Grype.DBMaxAge)
		},
		DatabaseUpdatedAt: runner.DatabaseBuiltAt,
		Enqueuer:          queue.NewEnqueuer(config.JobQueue, store, encryptionKey),
		Store:             store,
	})
	if err != nil {
		return nil, nil, err
	}
	server, err := api.NewServer(config.API, handler)
	return slots, server, err
}

// stopSlots stops all slots at the same time and gives their scans up to timeout.
func stopSlots(slots []*slot, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var stopping sync.WaitGroup
	for _, s := range slots {
		stopping.Go(func() { s.stop(ctx) })
	}
	stopping.Wait()
}
