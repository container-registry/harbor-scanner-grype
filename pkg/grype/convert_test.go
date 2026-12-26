package grype

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

func TestConvertSBOM(t *testing.T) {
	// The samples come from Syft 1.58.0.
	fake := newFake(
		t,
		fakeRun{Args: "convert /sbom.json -o spdx-json@2.3", Stdout: "testdata/syft-spdx.json"},
		fakeRun{Args: "convert /sbom.json -o cyclonedx-json@1.6", Stdout: "testdata/syft-cyclonedx.json"},
	)
	w := newTestWorkspace(t)
	for mediaType, sample := range map[harbor.MediaType]string{
		harbor.MediaTypeSPDX:      "testdata/syft-spdx.json",
		harbor.MediaTypeCycloneDX: "testdata/syft-cyclonedx.json",
	} {
		document, err := w.convertSBOM(t.Context(), fake, sbom{path: "/sbom.json"}, mediaType)
		require.NoError(t, err)

		artifact := testRequest("https://core", credentials{}).Artifact
		content, err := json.Marshal(sbomReport(artifact, testScanner, testTime, mediaType, document))
		require.NoError(t, err)
		var report struct {
			GeneratedAt string `json:"generated_at"`
			MediaType   string `json:"media_type"`
			SBOM        json.RawMessage
		}
		require.NoError(t, json.Unmarshal(content, &report))
		assert.Equal(t, "2026-12-26T06:00:00Z", report.GeneratedAt)
		assert.Equal(t, string(mediaType), report.MediaType)
		assert.JSONEq(t, readFile(t, sample), string(report.SBOM))
	}
}

func TestConvertSBOM_Errors(t *testing.T) {
	convert := func(run fakeRun, mediaType harbor.MediaType) error {
		_, err := newTestWorkspace(t).convertSBOM(t.Context(), newFake(t, run), sbom{path: "/sbom.json"}, mediaType)
		return err
	}
	err := convert(fakeRun{}, harbor.MediaTypeSPDX)
	assert.Equal(t, ErrorIncompleteReport, scanError(t, err).Kind)
	err = convert(fakeRun{Stdout: "testdata/syft-cyclonedx.json"}, harbor.MediaTypeSPDX)
	assert.Equal(t, ErrorIncompleteReport, scanError(t, err).Kind)
	err = convert(fakeRun{Stdout: "testdata/syft-spdx.json", ExitCode: 1}, harbor.MediaTypeSPDX)
	assert.Equal(t, ErrorUnknown, scanError(t, err).Kind)
	require.EqualError(t, convert(fakeRun{}, "text/plain"), `unsupported SBOM media type: "text/plain"`)
}
