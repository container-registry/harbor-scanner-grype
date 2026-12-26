package main

import (
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const runMain = "TEST_RUN_MAIN"

// The test binary is also the program, when this variable is set.
func TestMain(m *testing.M) {
	if os.Getenv(runMain) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

// program runs the program with only the given environment.
func program(t *testing.T, env []string, args ...string) (output string, exitCode int) {
	t.Helper()
	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), executable, args...)
	cmd.Env = append(env, runMain+"=1", "GOCOVERDIR="+t.TempDir())
	content, err := cmd.CombinedOutput()
	if err != nil {
		require.IsType(t, &exec.ExitError{}, err)
	}
	return string(content), cmd.ProcessState.ExitCode()
}

func TestVersion(t *testing.T) {
	// Guards the -ldflags contract: the variable must exist and be settable.
	output, exitCode := program(t, nil, "-version")
	assert.Equal(t, version+"\n", output)
	assert.NotEmpty(t, version)
	assert.Zero(t, exitCode)
}

func TestConfigurationErrors(t *testing.T) {
	apiKey := "SCANNER_API_AUTH_API_KEY=api-key-0123456789-0123456789-01"
	registries := "SCANNER_REGISTRY_ALLOWED_URLS=https://harbor.example.com"
	for name, tc := range map[string]struct {
		env      []string
		expected string
	}{
		"no API key":        {nil, "SCANNER_API_AUTH_API_KEY"},
		"no registry":       {[]string{apiKey}, "SCANNER_REGISTRY_ALLOWED_URLS"},
		"no encryption key": {[]string{apiKey, registries}, "SCANNER_STORE_ENCRYPTION_KEY_FILE"},
		"wrong duration":    {[]string{"SCANNER_GRYPE_TIMEOUT=5"}, "SCANNER_GRYPE_TIMEOUT"},
	} {
		t.Run(name, func(t *testing.T) {
			output, exitCode := program(t, tc.env)
			assert.Contains(t, output, tc.expected)
			assert.NotContains(t, output, "Starting the adapter")
			assert.Equal(t, 1, exitCode)
		})
	}
}
