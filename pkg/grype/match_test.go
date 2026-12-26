package grype

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grypeDocument returns a report of Grype for an image with this distribution.
func grypeDocument(distro, matches string) string {
	return fmt.Sprintf(`{"matches": %s, "ignoredMatches": [{"vulnerability": {"id": "CVE-0"}}], "distro": {"name": %q, "version": "1"}, "descriptor": {"name": "grype"}}`,
		matches, distro)
}

// matchIDs returns the vulnerabilities that a fake Grype finds in an image with
// this number of packages of the operating system.
func matchIDs(t *testing.T, run fakeRun, osPackages int) (ids []string, err error) {
	t.Helper()
	err = newTestWorkspace(t).matchSBOM(t.Context(), newFake(t, run), nil, sbom{path: "/sbom.json", osPackages: osPackages}, func(m match) {
		ids = append(ids, m.Vulnerability.ID)
	})
	return ids, err
}

// Grype ends with exit code 0 and without matches in all of these cases. The
// samples come from Grype 0.124.0. An image like this must never look clean.
func TestMatchSBOM_NoDistroData(t *testing.T) {
	testCases := []struct{ name, stdout, stderr, reason string }{
		{"unknown distribution", "testdata/grype-unknown-distro.json", "testdata/grype-unknown-distro.stderr", "operating system not recognized; no vulnerability data applies"},
		{"no distribution", "testdata/grype-no-distro.json", "testdata/grype-no-distro.stderr", "operating system not recognized; no vulnerability data applies"},
		// Grype prints nothing in this case if the packages are from Alpine.
		{"no distribution and no warning", "testdata/grype-no-distro.json", "", "operating system not recognized; no vulnerability data applies"},
		{"release without data", "testdata/grype-no-data.json", "testdata/grype-no-data.stderr", `no vulnerability data for this operating system release: "debian 99"`},
		{"warning about some packages", "testdata/grype-debian.json", "testdata/grype-no-distro.stderr", "operating system not recognized; no vulnerability data applies"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			run := fakeRun{Args: "sbom:/sbom.json", Stdout: tc.stdout, Stderr: tc.stderr}
			_, err := matchIDs(t, run, 1)
			assert.Equal(t, ErrorUnknownDistro, scanError(t, err).Kind)
			require.EqualError(t, err, tc.reason)

			// Without such packages the distribution does not matter.
			_, err = matchIDs(t, run, 0)
			require.NoError(t, err)
		})
	}
}

func TestMatchSBOM_WarningBehindMuchOutput(t *testing.T) {
	stderr := readFile(t, "testdata/grype-no-data.stderr") + strings.Repeat("[0001] DEBUG something\n", maxDiagnostics/10)
	_, err := matchIDs(t, fakeRun{Stdout: "testdata/grype-no-data.json", Stderr: writeFile(t, stderr)}, 1)
	assert.Equal(t, ErrorUnknownDistro, scanError(t, err).Kind)
}

func TestMatchSBOM_IncompleteReport(t *testing.T) {
	whole, err := os.ReadFile("testdata/grype-debian.json")
	require.NoError(t, err)
	for name, stdout := range map[string]string{
		"empty":            "",
		"cut":              string(whole[:len(whole)-3]),
		"no matches key":   `{"distro": {"name": "debian"}, "descriptor": {"name": "grype"}}`,
		"null matches":     grypeDocument("debian", "null"),
		"match without id": grypeDocument("debian", `[{}]`),
		"other tool":       `{"matches": [], "distro": {"name": "debian"}, "descriptor": {"name": "syft"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := matchIDs(t, fakeRun{Stdout: writeFile(t, stdout)}, 1)
			assert.Equal(t, ErrorIncompleteReport, scanError(t, err).Kind)
		})
	}

	_, err = matchIDs(t, fakeRun{Stdout: "testdata/grype-debian.json", ExitCode: 1}, 1)
	assert.Equal(t, ErrorUnknown, scanError(t, err).Kind)
}

func TestMatchSBOM(t *testing.T) {
	ids, err := matchIDs(t, fakeRun{Stdout: "testdata/grype-debian.json"}, 3)
	require.NoError(t, err)
	assert.Equal(t, []string{"CVE-2011-3389", "CVE-2019-17543", "CVE-2023-45918"}, ids)

	// The ignored match is not in the result, and a clean image has none.
	ids, err = matchIDs(t, fakeRun{Stdout: writeFile(t, grypeDocument("debian", "[]"))}, 3)
	require.NoError(t, err)
	assert.Empty(t, ids)
}
