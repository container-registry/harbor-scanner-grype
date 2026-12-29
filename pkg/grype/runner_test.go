package grype

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
)

func TestNewRunner(t *testing.T) {
	directory := t.TempDir()
	t.Chdir(directory)
	require.NoError(t, os.MkdirAll(filepath.Join("reports", workspacePrefix+"old", "tmp"), 0o700))

	r, err := NewRunner(etc.Grype{Binary: newFake(t), SyftBinary: "sh", CacheDir: "cache", ReportsDir: "reports"})
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(r.config.SyftBinary), r.config.SyftBinary)
	assert.Equal(t, filepath.Join(directory, "cache"), r.config.CacheDir)
	assert.Equal(t, filepath.Join(directory, "reports"), r.config.ReportsDir)
	entries, err := os.ReadDir("reports")
	require.NoError(t, err)
	assert.Empty(t, entries)
}

func TestNewRunner_Errors(t *testing.T) {
	_, err := NewRunner(etc.Grype{Binary: "sh", SyftBinary: "does-not-exist"})
	require.ErrorIs(t, err, exec.ErrNotFound)
	require.ErrorContains(t, err, "SCANNER_SYFT_BINARY: ")

	file := writeFile(t, "")
	_, err = NewRunner(etc.Grype{Binary: "sh", SyftBinary: "sh", CacheDir: t.TempDir(), ReportsDir: file})
	require.ErrorContains(t, err, "SCANNER_GRYPE_REPORTS_DIR: ")
}
