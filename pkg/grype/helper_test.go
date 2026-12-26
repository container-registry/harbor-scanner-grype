package grype

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// fakeRun is what the fake program does when its arguments start with Args.
type fakeRun struct {
	Args string
	// Stdout and Stderr are files that it copies.
	Stdout, Stderr string
	ExitCode       int
	// Hang makes it start a child that has the same output, and then wait.
	Hang bool
}

// fakeCall is one recorded run of the fake program.
type fakeCall struct {
	Args []string
	Env  []string
	Dir  string
	// AuthFiles lists the content of DOCKER_CONFIG.
	AuthFiles []string
}

// The test binary is also the fake program. It gets no variable from the test,
// so it finds its script next to the link that it was started from.
func TestMain(m *testing.M) {
	if script := os.Args[0] + ".json"; fileExists(script) {
		// Unlike os.Exit, this writes no warning about coverage data.
		syscall.Exit(runFake(script))
	}
	os.Exit(m.Run())
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func runFake(script string) int {
	must := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake program:", err)
			syscall.Exit(99)
		}
	}
	content, err := os.ReadFile(script)
	must(err)
	var runs []fakeRun
	must(json.Unmarshal(content, &runs))

	call := fakeCall{Args: os.Args[1:], Env: os.Environ()}
	call.Dir, err = os.Getwd()
	must(err)
	entries, err := os.ReadDir(os.Getenv("DOCKER_CONFIG"))
	must(err)
	for _, entry := range entries {
		call.AuthFiles = append(call.AuthFiles, entry.Name())
	}
	line, err := json.Marshal(call)
	must(err)
	log, err := os.OpenFile(script+".calls", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	must(err)
	_, err = log.Write(append(line, '\n'))
	must(err)

	for _, run := range runs {
		if !strings.HasPrefix(strings.Join(call.Args, " "), run.Args) {
			continue
		}
		copyTo := func(w io.Writer, path string) {
			if path != "" {
				content, err := os.ReadFile(path)
				must(err)
				_, err = w.Write(content)
				must(err)
			}
		}
		copyTo(os.Stdout, run.Stdout)
		copyTo(os.Stderr, run.Stderr)
		if run.Hang {
			child := exec.Command("/bin/sleep", "60")
			child.Stdout = os.Stdout
			must(child.Start())
			must(os.WriteFile(script+".child", fmt.Append(nil, child.Process.Pid), 0o600))
			time.Sleep(time.Minute)
		}
		return run.ExitCode
	}
	fmt.Fprintln(os.Stderr, "fake program: unexpected arguments", call.Args)
	return 98
}

// newFake returns the path of a program that does the first run that matches.
func newFake(t *testing.T, runs ...fakeRun) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake")
	executable, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, os.Symlink(executable, path))
	for i := range runs {
		for _, file := range []*string{&runs[i].Stdout, &runs[i].Stderr} {
			if *file != "" {
				*file, err = filepath.Abs(*file)
				require.NoError(t, err)
			}
		}
	}
	script, err := json.Marshal(runs)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path+".json", script, 0o600))
	return path
}

// fakeCalls returns the runs of the fake program so far.
func fakeCalls(t *testing.T, path string) []fakeCall {
	t.Helper()
	content, err := os.ReadFile(path + ".json.calls")
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var calls []fakeCall
	for line := range strings.Lines(string(content)) {
		var call fakeCall
		require.NoError(t, json.Unmarshal([]byte(line), &call))
		calls = append(calls, call)
	}
	return calls
}

func newTestWorkspace(t *testing.T) *workspace {
	t.Helper()
	w, err := newWorkspace(t.TempDir())
	require.NoError(t, err)
	return w
}

// writeFile returns the path of a new file.
func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// captureLogs collects everything that is logged during the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &logs
}
