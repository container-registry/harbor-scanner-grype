package grype

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}

func TestRun_KeepsOutputAndExitCode(t *testing.T) {
	fake := newFake(t, fakeRun{Args: "scan", Stdout: writeFile(t, "report"), Stderr: writeFile(t, "problem"), ExitCode: 3})
	w := newTestWorkspace(t)

	out, err := w.run(t.Context(), command{name: "syft", binary: fake, args: []string{"scan", "x"}})
	var exitErr *exec.ExitError
	require.ErrorAs(t, err, &exitErr)
	assert.Equal(t, 3, exitErr.ExitCode())
	assert.Equal(t, "report", readFile(t, out.stdout))
	assert.Equal(t, "problem", readFile(t, out.stderr))
	assert.Equal(t, w.dir, filepath.Dir(out.stdout))
}

func TestRun_MinimalEnvironment(t *testing.T) {
	t.Setenv("SCANNER_REDIS_URL", "redis://user:s3cret@redis:6379")
	t.Setenv("GRYPE_REGISTRY_AUTH_PASSWORD", "s3cret")
	t.Setenv("DOCKER_CONFIG", "/home/someone/.docker")
	t.Setenv("HTTPS_PROXY", "http://proxy:3128")
	fake := newFake(t, fakeRun{})
	w := newTestWorkspace(t)

	_, err := w.run(t.Context(), command{name: "syft", binary: fake, env: []string{"SYFT_X=1"}})
	require.NoError(t, err)
	calls := fakeCalls(t, fake)
	require.Len(t, calls, 1)

	allowed := map[string]string{
		"HOME": w.tempDir(), "TMPDIR": w.tempDir(), "XDG_CACHE_HOME": w.tempDir(), "XDG_CONFIG_HOME": w.tempDir(),
		"DOCKER_CONFIG": w.authDir(), "REGISTRY_AUTH_FILE": w.authDir() + "/auth.json",
		"NO_COLOR": "1", "SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
		"HTTPS_PROXY": "http://proxy:3128", "SYFT_X": "1",
	}
	for _, name := range inheritedVariables {
		if value, ok := os.LookupEnv(name); ok {
			allowed[name] = value
		}
	}
	expected := make([]string, 0, len(allowed))
	for name, value := range allowed {
		expected = append(expected, name+"="+value)
	}
	assert.ElementsMatch(t, expected, calls[0].Env)
	assert.Empty(t, calls[0].AuthFiles)
	directory, err := filepath.EvalSymlinks(w.tempDir())
	require.NoError(t, err)
	assert.Equal(t, directory, calls[0].Dir)
}

func TestRun_CancelKillsTheProcessGroup(t *testing.T) {
	fake := newFake(t, fakeRun{Hang: true})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	childFile := fake + ".json.child"
	go func() {
		for ctx.Err() == nil && !fileExists(childFile) {
			time.Sleep(10 * time.Millisecond)
		}
		// The file exists before it has content.
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	_, err := newTestWorkspace(t).run(ctx, command{name: "syft", binary: fake})
	require.Error(t, err)
	pid, err := strconv.Atoi(readFile(t, childFile))
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return !running(pid) }, 5*time.Second, 10*time.Millisecond)
}

// running reports whether the process exists. A killed one stays a zombie until
// the init process has collected it, and does not count.
func running(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	return err != nil || !strings.Contains(string(stat), ") Z ")
}

func TestRun_Errors(t *testing.T) {
	w := newTestWorkspace(t)
	_, err := w.run(t.Context(), command{name: "syft", binary: "/does/not/exist"})
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = w.run(t.Context(), command{name: "syft", binary: newFake(t)})
	require.ErrorContains(t, err, "creating an output file")
}
