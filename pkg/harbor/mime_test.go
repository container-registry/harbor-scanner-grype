package harbor

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMIMEType_String(t *testing.T) {
	assert.Equal(t, "application/vnd.oci.image.manifest.v1+json", MimeTypeOCIImageManifest.String())
	assert.Equal(t, "application/vnd.security.vulnerability.report; version=1.1", MimeTypeSecurityVulnerabilityReport.String())
	assert.Equal(t, "application/vnd.security.sbom.report+json; version=1.0", MimeTypeSecuritySBOMReport.String())
	assert.Equal(t, "application/vnd.scanner.adapter.error+json; version=1.0", MimeTypeError.String())
	assert.Empty(t, MIMEType{}.String())
}

func TestMIMEType_Parse(t *testing.T) {
	testCases := []struct {
		value    string
		expected MIMEType
	}{
		{"", MimeTypeSecurityVulnerabilityReport},
		{"*/*", MimeTypeSecurityVulnerabilityReport},
		{"application/vnd.security.vulnerability.report; version=1.1", MimeTypeSecurityVulnerabilityReport},
		{"application/vnd.security.vulnerability.report;version=1.1", MimeTypeSecurityVulnerabilityReport},
		{"application/vnd.security.sbom.report+json; version=1.0", MimeTypeSecuritySBOMReport},
		{"application/vnd.security.sbom.report+json", MimeTypeSecuritySBOMReport},
	}
	for _, tc := range testCases {
		t.Run(tc.value, func(t *testing.T) {
			var mt MIMEType
			require.NoError(t, mt.Parse(tc.value))
			assert.True(t, tc.expected.Equal(mt))
		})
	}

	for _, value := range []string{
		"application/json", "not a mime type",
		"application/vnd.security.vulnerability.report; version=1.0",
	} {
		assert.ErrorContains(t, new(MIMEType).Parse(value), "unsupported mime type")
	}
	assert.False(t, MimeTypeSecurityVulnerabilityReport.Equal(MimeTypeSecuritySBOMReport))
}

func TestCapability_JSON(t *testing.T) {
	const payload = `{
		"type": "sbom",
		"consumes_mime_types": ["application/vnd.oci.image.manifest.v1+json"],
		"produces_mime_types": ["application/vnd.security.sbom.report+json; version=1.0"],
		"parameters": {"sbom_media_types": ["application/spdx+json", "application/vnd.cyclonedx+json"]}
	}`
	var capability Capability
	require.NoError(t, json.Unmarshal([]byte(payload), &capability))
	assert.Equal(t, SupportedSBOMMediaTypes, capability.Parameters.SBOMMediaTypes)

	b, err := json.Marshal(capability)
	require.NoError(t, err)
	assert.JSONEq(t, payload, string(b))
}

func TestMIMEType_ParseDoesNotShareParams(t *testing.T) {
	for _, value := range []string{"", "*/*", MimeTypeSecurityVulnerabilityReport.String(), MimeTypeSecuritySBOMReport.String()} {
		var mt MIMEType
		require.NoError(t, mt.Parse(value))
		if mt.Params == nil {
			mt.Params = map[string]string{}
		}
		mt.Params["version"] = "changed"
		assert.NotEqual(t, "changed", MimeTypeSecurityVulnerabilityReport.Params["version"], value)
		assert.NotEqual(t, "changed", MimeTypeSecuritySBOMReport.Params["version"], value)
	}
}
