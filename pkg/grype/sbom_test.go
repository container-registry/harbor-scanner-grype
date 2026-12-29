package grype

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

const (
	testDigest = "sha256:32220ea48be72979c9f0810d69f3de9145c9584c2ee966c6ec26edbcf4640c0b"
	ociConfig  = "application/vnd.oci.image.config.v1+json"
	ociLayer   = "application/vnd.oci.image.layer.v1.tar+gzip"
)

func testRequest(registryURL string, c credentials) harbor.ScanRequest {
	request := harbor.ScanRequest{
		Registry: harbor.Registry{URL: registryURL},
		Artifact: harbor.Artifact{Repository: "library/app", Digest: testDigest, MimeType: harbor.MimeTypeOCIImageManifest.String()},
	}
	if c != (credentials{}) {
		request.Registry.Authorization = "Basic " + c.basic()
	}
	return request
}

// syftDocument returns an SBOM with one package of each type.
func syftDocument(t *testing.T, configType, layerType string, packageTypes ...string) string {
	t.Helper()
	artifacts := []map[string]string{}
	for _, packageType := range packageTypes {
		artifacts = append(artifacts, map[string]string{"name": "a", "version": "1", "type": packageType})
	}
	content, err := json.Marshal(artifacts)
	require.NoError(t, err)
	manifest := fmt.Sprintf(`{"config": {"mediaType": %q}, "layers": [{"mediaType": %q}]}`, configType, layerType)
	return fmt.Sprintf(`{"artifacts": %s, "source": {"type": "image", "metadata": {"manifest": %q}}, "distro": {}, "descriptor": {}}`,
		content, base64.StdEncoding.EncodeToString([]byte(manifest)))
}

func TestCreateSBOM(t *testing.T) {
	testCases := []struct {
		name, registryURL string
		credentials       credentials
		insecure          bool
		ref               string
		env               []string
	}{
		{"credentials", "https://Core.example.com", testCredentials, false, "core.example.com:443", []string{
			"SYFT_REGISTRY_AUTH_AUTHORITY=core.example.com:443", "SYFT_REGISTRY_AUTH_USERNAME=robot$scan", "SYFT_REGISTRY_AUTH_PASSWORD=p@ss/w0rd",
		}},
		{"anonymous", "https://core:8443", credentials{}, false, "core:8443", nil},
		{"plain HTTP", "http://core:8080", credentials{}, false, "core:8080", []string{"SYFT_REGISTRY_INSECURE_USE_HTTP=true"}},
		{"insecure", "https://core", credentials{}, true, "core:443", []string{"SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFake(t, fakeRun{Args: "scan", Stdout: "testdata/syft-debian.json"})
			target, err := newTarget(testRequest(tc.registryURL, tc.credentials))
			require.NoError(t, err)
			w := newTestWorkspace(t)

			result, err := w.createSBOM(t.Context(), fake, target, tc.insecure)
			require.NoError(t, err)
			assert.Equal(t, sbom{path: result.path, osPackages: 2}, result)
			assert.FileExists(t, result.path)

			calls := fakeCalls(t, fake)
			require.Len(t, calls, 1)
			// The arguments are compared in full: they must not hold the credentials.
			assert.Equal(t, []string{"scan", "registry:" + tc.ref + "/library/app@" + testDigest, "-o", "syft-json"}, calls[0].Args)
			var env []string
			for _, entry := range calls[0].Env {
				if strings.HasPrefix(entry, "SYFT_REGISTRY_") {
					env = append(env, entry)
				}
			}
			assert.Equal(t, tc.env, env)
		})
	}
}

func TestCreateSBOM_Failures(t *testing.T) {
	whole, err := os.ReadFile("testdata/syft-debian.json")
	require.NoError(t, err)
	testCases := []struct {
		name, stdout, stderr string
		exitCode             int
		kind                 ErrorKind
	}{
		{"interrupted pull", "", "", 0, ErrorIncompleteReport},
		{"cut document", string(whole[:len(whole)/2]), "", 0, ErrorIncompleteReport},
		{"no manifest", `{"artifacts": [], "source": {}, "distro": {}, "descriptor": {}}`, "", 0, ErrorIncompleteReport},
		{"complete document with an exit code", string(whole), "", 1, ErrorUnknown},
		{"missing image", "", resolveError("GET MANIFEST_UNKNOWN: unknown"), 1, ErrorImageNotFound},
		{"Helm chart", syftDocument(t, "application/vnd.cncf.helm.config.v1+json", "application/vnd.cncf.helm.chart.content.v1.tar+gzip"), "", 0, ErrorNotAnImage},
		{"signature", syftDocument(t, ociConfig, "application/vnd.dev.cosign.simplesigning.v1+json"), "", 0, ErrorNotAnImage},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFake(t, fakeRun{Stdout: writeFile(t, tc.stdout), Stderr: writeFile(t, tc.stderr), ExitCode: tc.exitCode})
			_, err := newTestWorkspace(t).createSBOM(t.Context(), fake, target{ref: "core:443/a@" + testDigest}, false)
			assert.Equal(t, tc.kind, scanError(t, err).Kind, err)
		})
	}
}

func TestReadSBOM_CountsOSPackages(t *testing.T) {
	result, err := readSBOM(writeFile(t, syftDocument(t, ociConfig, ociLayer, "deb", "npm", "rpm", "go-module", "apk")))
	require.NoError(t, err)
	assert.Equal(t, 3, result.osPackages)

	result, err = readSBOM(writeFile(t, syftDocument(t, ociConfig, ociLayer)))
	require.NoError(t, err)
	assert.Zero(t, result.osPackages)
}

func TestNewTarget_Errors(t *testing.T) {
	for _, authorization := range []string{"Bearer s3cret", "Basic s3cret", "s3cret", "Basic OnMzY3JldA=="} {
		request := testRequest("https://core", credentials{})
		request.Registry.Authorization = authorization
		_, err := newTarget(request)
		require.EqualError(t, err, "the registry authorization is not Basic with a username and a password")
	}
	_, err := newTarget(testRequest("ftp://core", credentials{}))
	require.Error(t, err)
}
