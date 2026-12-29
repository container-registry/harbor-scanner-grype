package harbor

import (
	"encoding/json"
	"fmt"
	"maps"
	"mime"
	"slices"
	"strings"
)

// MediaType is the format of an SBOM document.
type MediaType string

const (
	MediaTypeSPDX      MediaType = "application/spdx+json"
	MediaTypeCycloneDX MediaType = "application/vnd.cyclonedx+json"
)

// SupportedSBOMMediaTypes lists the SBOM formats the adapter can produce.
var SupportedSBOMMediaTypes = []MediaType{MediaTypeSPDX, MediaTypeCycloneDX}

// MIMEType is a MIME type with its parameters.
type MIMEType struct {
	Type    string
	Subtype string
	Params  map[string]string
}

// The MIME types of the Harbor Scanner Adapter API.
var (
	MimeTypeOCIImageManifest            = newMIMEType("vnd.oci.image.manifest.v1+json", "")
	MimeTypeDockerImageManifestV2       = newMIMEType("vnd.docker.distribution.manifest.v2+json", "")
	MimeTypeScanResponse                = newMIMEType("vnd.scanner.adapter.scan.response+json", "1.0")
	MimeTypeSecurityVulnerabilityReport = newMIMEType("vnd.security.vulnerability.report", "1.1")
	MimeTypeSecuritySBOMReport          = newMIMEType("vnd.security.sbom.report+json", "1.0")
	MimeTypeMetadata                    = newMIMEType("vnd.scanner.adapter.metadata+json", "1.0")
	MimeTypeError                       = newMIMEType("vnd.scanner.adapter.error+json", "1.0")
)

func newMIMEType(subtype, version string) MIMEType {
	mt := MIMEType{Type: "application", Subtype: subtype}
	if version != "" {
		mt.Params = map[string]string{"version": version}
	}
	return mt
}

func (mt MIMEType) MarshalJSON() ([]byte, error) {
	return json.Marshal(mt.String())
}

func (mt *MIMEType) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	return mt.Parse(s)
}

func (mt MIMEType) String() string {
	if mt.Type == "" || mt.Subtype == "" {
		return ""
	}
	s := mt.Type + "/" + mt.Subtype
	if len(mt.Params) == 0 {
		return s
	}
	params := make([]string, 0, len(mt.Params))
	for _, k := range slices.Sorted(maps.Keys(mt.Params)) {
		params = append(params, k+"="+mt.Params[k])
	}
	return s + "; " + strings.Join(params, ";")
}

// Parse resolves value to one of the report types the adapter produces. An
// empty value or "*/*" selects the vulnerability report. The version parameter
// may be left out, but a version the adapter does not produce is an error.
func (mt *MIMEType) Parse(value string) error {
	if value == "" || value == "*/*" {
		*mt = clone(MimeTypeSecurityVulnerabilityReport)
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(value)
	if err != nil {
		return fmt.Errorf("unsupported mime type: %s: %w", value, err)
	}
	for _, report := range []MIMEType{MimeTypeSecurityVulnerabilityReport, MimeTypeSecuritySBOMReport} {
		if mediaType != report.Type+"/"+report.Subtype {
			continue
		}
		if version, ok := params["version"]; ok && version != report.Params["version"] {
			break
		}
		*mt = clone(report)
		return nil
	}
	return fmt.Errorf("unsupported mime type: %s", value)
}

// clone copies the parameters, so that a change of a parsed value cannot reach the
// report types that the adapter advertises.
func clone(mt MIMEType) MIMEType {
	mt.Params = maps.Clone(mt.Params)
	return mt
}

// Equal reports whether both MIME types have the same type, subtype and parameters.
func (mt MIMEType) Equal(other MIMEType) bool {
	return mt.Type == other.Type && mt.Subtype == other.Subtype && maps.Equal(mt.Params, other.Params)
}
