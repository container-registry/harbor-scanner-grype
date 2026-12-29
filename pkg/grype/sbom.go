package grype

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// osPackageTypes are the package types of Syft whose vulnerabilities depend on
// the distribution.
var osPackageTypes = []string{"deb", "rpm", "apk", "alpm", "portage"}

// sbom is the package list of an image in the format of Syft.
type sbom struct {
	path string
	// osPackages counts the packages from osPackageTypes.
	osPackages int
}

// target is an image in a registry.
type target struct {
	ref         string
	plainHTTP   bool
	credentials credentials
}

func newTarget(request harbor.ScanRequest) (target, error) {
	ref, plainHTTP, err := request.GetImageRef()
	if err != nil {
		return target{}, err
	}
	t := target{ref: ref, plainHTTP: plainHTTP}
	if request.Registry.Authorization == "" {
		return t, nil
	}
	parser := http.Request{Header: http.Header{"Authorization": {request.Registry.Authorization}}}
	username, password, ok := parser.BasicAuth()
	if !ok || username == "" || password == "" {
		return target{}, errors.New("the registry authorization is not Basic with a username and a password")
	}
	t.credentials = credentials{username: username, password: password}
	return t, nil
}

// environ returns the registry settings of Syft. Without an authority, Syft
// would send the credentials to any host.
func (t target) environ(insecure bool) []string {
	var env []string
	if t.credentials != (credentials{}) {
		authority, _, _ := strings.Cut(t.ref, "/")
		env = append(env,
			"SYFT_REGISTRY_AUTH_AUTHORITY="+authority,
			"SYFT_REGISTRY_AUTH_USERNAME="+t.credentials.username,
			"SYFT_REGISTRY_AUTH_PASSWORD="+t.credentials.password)
	}
	if t.plainHTTP {
		env = append(env, "SYFT_REGISTRY_INSECURE_USE_HTTP=true")
	}
	if insecure {
		env = append(env, "SYFT_REGISTRY_INSECURE_SKIP_TLS_VERIFY=true")
	}
	return env
}

// createSBOM pulls the image with Syft. This is the only access to the registry.
func (w *workspace) createSBOM(ctx context.Context, binary string, t target, insecure bool) (sbom, error) {
	out, err := w.run(ctx, command{
		name:   "syft",
		binary: binary,
		args:   []string{"scan", "registry:" + t.ref, "-o", "syft-json"},
		env:    t.environ(insecure),
	})
	if err != nil {
		return sbom{}, failure(ctx, "syft", out, err, t.credentials)
	}
	return readSBOM(out.stdout)
}

func readSBOM(path string) (sbom, error) {
	result := sbom{path: path}
	var source struct {
		Metadata struct{ Manifest []byte }
	}
	err := decodeFile(path, []string{"artifacts", "source", "distro", "descriptor"}, func(d *json.Decoder, key string) error {
		switch key {
		case "artifacts":
			return decodeArray(d, func(artifact struct{ Type string }) {
				if slices.Contains(osPackageTypes, artifact.Type) {
					result.osPackages++
				}
			})
		case "source":
			return d.Decode(&source)
		}
		return skipValue(d)
	})
	if err != nil {
		return sbom{}, incompleteReport("syft", err)
	}
	if err := checkManifest(source.Metadata.Manifest); err != nil {
		return sbom{}, err
	}
	return result, nil
}

// incompleteReport hides the details, which mean nothing to a user of Harbor.
func incompleteReport(tool string, err error) *ScanError {
	slog.Error("Reading the output of a scanner failed", slog.String("tool", tool), slog.String("err", err.Error()))
	return &ScanError{ErrorIncompleteReport, tool + " did not return a complete result, start the scan again"}
}

// checkManifest returns an error if the artifact is not a container image, for
// example a Helm chart or a signature. Syft finds no packages in those, which
// would look like an image without vulnerabilities.
func checkManifest(content []byte) error {
	type descriptor struct{ MediaType string }
	var manifest struct {
		Config descriptor
		Layers []descriptor
	}
	if err := json.Unmarshal(content, &manifest); err != nil {
		return incompleteReport("syft", fmt.Errorf("image manifest: %w", err))
	}
	switch manifest.Config.MediaType {
	case "application/vnd.oci.image.config.v1+json", "application/vnd.docker.container.image.v1+json":
	default:
		return notAnImage(manifest.Config.MediaType)
	}
	for _, layer := range manifest.Layers {
		if !strings.HasPrefix(layer.MediaType, "application/vnd.oci.image.layer.") &&
			!strings.HasPrefix(layer.MediaType, "application/vnd.docker.image.rootfs.") {
			return notAnImage(layer.MediaType)
		}
	}
	return nil
}

func notAnImage(mediaType string) *ScanError {
	return &ScanError{ErrorNotAnImage, fmt.Sprintf("the artifact is not a container image, it contains %.100q", mediaType)}
}
