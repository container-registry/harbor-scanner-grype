package api

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/registry"
)

// CheckRegistry returns nil when a scan request may name the registry rawURL.
// The error is ready for WriteJSONError. A URL that is more than scheme, host
// and port is an error even when config allows any registry.
func CheckRegistry(config etc.Registry, rawURL string) *harbor.Error {
	normalized, err := registry.NormalizeURL(rawURL)
	if err != nil {
		return &harbor.Error{HTTPCode: http.StatusUnprocessableEntity, Message: err.Error()}
	}
	if config.InsecureAllowAny || slices.Contains(config.AllowedURLs, normalized) {
		return nil
	}
	return &harbor.Error{
		HTTPCode: http.StatusUnprocessableEntity,
		Message:  fmt.Sprintf("registry %s is not in SCANNER_REGISTRY_ALLOWED_URLS", normalized),
	}
}
