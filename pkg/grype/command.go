package grype

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// inheritedVariables are the only variables that a child process gets from the
// environment of the adapter: proxies and certificate authorities.
var inheritedVariables = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
}

// command is one run of Syft or Grype.
type command struct {
	// name names the output files and is unique in a workspace.
	name   string
	binary string
	// args are visible to every user of the host, so they must not hold secrets.
	args []string
	env  []string
}

// output holds the paths of what a command has written.
type output struct {
	stdout, stderr string
}

// run executes c in the workspace. The output goes to files, because a report
// can be too large to keep in memory. It is there also after an error. When ctx
// ends, the command is killed together with every process that it has started.
func (w *workspace) run(ctx context.Context, c command) (output, error) {
	out := output{
		stdout: filepath.Join(w.dir, c.name+".out"),
		stderr: filepath.Join(w.dir, c.name+".err"),
	}
	stdout, err := createFile(out.stdout)
	if err != nil {
		return out, err
	}
	defer stdout.Close()
	stderr, err := createFile(out.stderr)
	if err != nil {
		return out, err
	}
	defer stderr.Close()

	cmd := exec.CommandContext(ctx, c.binary, c.args...)
	// The tools read a configuration file from the current directory.
	cmd.Dir = w.tempDir()
	cmd.Env = w.environ(c.env...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	killGroupOnCancel(cmd)
	return out, cmd.Run()
}

// environ returns the complete environment of a child process.
func (w *workspace) environ(variables ...string) []string {
	env := []string{
		"HOME=" + w.tempDir(),
		"TMPDIR=" + w.tempDir(),
		"XDG_CACHE_HOME=" + w.tempDir(),
		"XDG_CONFIG_HOME=" + w.tempDir(),
		"DOCKER_CONFIG=" + w.authDir(),
		"REGISTRY_AUTH_FILE=" + filepath.Join(w.authDir(), "auth.json"),
		"NO_COLOR=1",
		"SYFT_CHECK_FOR_APP_UPDATE=false",
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
	}
	for _, name := range inheritedVariables {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	env = append(env, w.variables...)
	return append(env, variables...)
}

func createFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("creating an output file: %w", err)
	}
	return file, nil
}
