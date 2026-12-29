package grype

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWorkspace_Remove(t *testing.T) {
	reports := t.TempDir()
	w, err := newWorkspace(reports)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(w.tempDir(), "layer"), nil, 0o600))
	w.remove()
	assert.NoDirExists(t, w.dir)

	_, err = newWorkspace(filepath.Join(reports, "missing"))
	require.ErrorContains(t, err, "creating the scan directory")
}

func TestRemoveStaleWorkspaces(t *testing.T) {
	reports := t.TempDir()
	stale, err := newWorkspace(reports)
	require.NoError(t, err)
	other := filepath.Join(reports, "other")
	require.NoError(t, os.Mkdir(other, 0o700))
	file := filepath.Join(reports, workspacePrefix+"file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	require.NoError(t, removeStaleWorkspaces(reports))
	assert.NoDirExists(t, stale.dir)
	assert.DirExists(t, other)
	assert.FileExists(t, file)
	require.Error(t, removeStaleWorkspaces(filepath.Join(reports, "missing")))
}
