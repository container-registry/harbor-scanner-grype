// Package grype scans images with the Syft and Grype programs.
package grype

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const workspacePrefix = "grype-scan-"

// workspace is the private directory of one scan. It holds the output and all
// temporary files of the child processes, which leave files behind when they
// are killed.
type workspace struct {
	dir string
	// variables are added to the environment of each child process.
	variables []string
}

func newWorkspace(reportsDir string) (*workspace, error) {
	dir, err := os.MkdirTemp(reportsDir, workspacePrefix)
	if err != nil {
		return nil, fmt.Errorf("creating the scan directory: %w", err)
	}
	w := &workspace{dir: dir}
	for _, path := range []string{w.tempDir(), w.authDir()} {
		if err := os.Mkdir(path, 0o700); err != nil {
			w.remove()
			return nil, fmt.Errorf("creating the scan directory: %w", err)
		}
	}
	return w, nil
}

func (w *workspace) tempDir() string { return filepath.Join(w.dir, "tmp") }

// authDir is the Docker configuration directory of the child processes. It
// stays empty, so that they never use a registry login of the host.
func (w *workspace) authDir() string { return filepath.Join(w.dir, "auth") }

func (w *workspace) remove() {
	if err := os.RemoveAll(w.dir); err != nil {
		slog.Warn("Removing the scan directory failed", slog.String("path", w.dir), slog.String("err", err.Error()))
	}
}

// removeStaleWorkspaces deletes what an adapter that was killed has left behind.
// It must run before the first scan, and reportsDir must belong to one adapter.
func removeStaleWorkspaces(reportsDir string) error {
	entries, err := os.ReadDir(reportsDir)
	if err != nil {
		return fmt.Errorf("listing the reports directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), workspacePrefix) {
			continue
		}
		path := filepath.Join(reportsDir, entry.Name())
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("removing an old scan directory: %w", err)
		}
		slog.Info("Removed the scan directory of a previous process", slog.String("path", path))
	}
	return nil
}
