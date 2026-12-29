package grype

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// sbomFormat is the name of a format in Syft and what each document of it has.
type sbomFormat struct {
	name     string
	required []string
}

// The versions are fixed, so that a new Syft does not change the reports.
var sbomFormats = map[harbor.MediaType]sbomFormat{
	harbor.MediaTypeSPDX:      {"spdx-json@2.3", []string{"spdxVersion", "SPDXID", "creationInfo"}},
	harbor.MediaTypeCycloneDX: {"cyclonedx-json@1.6", []string{"bomFormat", "specVersion", "metadata"}},
}

// convertSBOM returns the package list in a standard format. It does not read
// the image again.
func (w *workspace) convertSBOM(ctx context.Context, binary string, s sbom, mediaType harbor.MediaType) (json.RawMessage, error) {
	format, ok := sbomFormats[mediaType]
	if !ok {
		return nil, fmt.Errorf("unsupported SBOM media type: %q", mediaType)
	}
	out, err := w.run(ctx, command{
		name:   "convert-" + format.name,
		binary: binary,
		args:   []string{"convert", s.path, "-o", format.name},
	})
	if err != nil {
		return nil, failure(ctx, "syft", out, err, credentials{})
	}
	err = decodeFile(out.stdout, format.required, func(d *json.Decoder, _ string) error { return skipValue(d) })
	if err != nil {
		return nil, incompleteReport("syft", err)
	}
	return os.ReadFile(out.stdout)
}

func sbomReport(artifact harbor.Artifact, scanner harbor.Scanner, generatedAt time.Time, mediaType harbor.MediaType, document json.RawMessage) harbor.ScanReport {
	return harbor.ScanReport{
		GeneratedAt: generatedAt,
		Artifact:    artifact,
		Scanner:     scanner,
		MediaType:   mediaType,
		SBOM:        document,
	}
}
