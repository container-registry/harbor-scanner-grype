// Command harbor-scanner-grype is a Harbor scanner adapter for Grype. The README
// describes its settings, which are environment variables.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/container-registry/harbor-scanner-grype/pkg/app"
	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: etc.LogLevel()})))
	if err := run(); err != nil {
		slog.Error("The adapter cannot run", slog.String("err", err.Error()))
		os.Exit(1)
	}
}

func run() error {
	config, err := etc.GetConfig()
	if err != nil {
		return fmt.Errorf("reading the configuration: %w", err)
	}
	// SIGTERM is what Kubernetes and Docker send to stop a container.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// A second signal ends the program at once.
	context.AfterFunc(ctx, stop)
	return app.Run(ctx, config, etc.BuildInfo{Version: version})
}
