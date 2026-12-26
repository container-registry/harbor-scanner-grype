// Package v1 implements version 1 of the Harbor Scanner Adapter API and the
// probes of the adapter.
package v1

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/http/api"
	"github.com/container-registry/harbor-scanner-grype/pkg/persistence"
)

const (
	propertyScannerType       = "harbor.scanner-adapter/scanner-type"
	propertyRegistryAuthType  = "harbor.scanner-adapter/registry-authorization-type"
	propertyDatabaseUpdatedAt = "harbor.scanner-adapter/vulnerability-database-updated-at"
)

// ErrStarting is in the errors of a ReadyFunc that are normal after a start.
var ErrStarting = errors.New("the adapter is starting")

// ReadyFunc returns an error when the adapter cannot serve scans.
type ReadyFunc func(ctx context.Context) error

// DatabaseUpdatedAtFunc returns the build time of the vulnerability database,
// or false when it is not known.
type DatabaseUpdatedAtFunc func(ctx context.Context) (time.Time, bool)

// Options holds what the handler depends on. All fields are required, except
// that BuildInfo may be empty.
type Options struct {
	BuildInfo etc.BuildInfo
	// Scanner is the scanner in the metadata, with the version of Grype.
	Scanner  harbor.Scanner
	Auth     etc.APIAuth
	Registry etc.Registry
	Refusals *api.RefusalLog
	Ready    ReadyFunc
	// Stopping reports whether the adapter takes no new scans, because it stops.
	Stopping          func() bool
	DatabaseUpdatedAt DatabaseUpdatedAtFunc
	Enqueuer          Enqueuer
	Store             persistence.Store
}

type handler struct {
	Options
	api.BaseHandler
}

type route struct {
	pattern string
	handle  http.HandlerFunc
}

// apiRoutes returns the routes that need the API key.
func (h *handler) apiRoutes() []route {
	return []route{
		{"GET /api/v1/metadata", h.getMetadata},
		{"POST /api/v1/scan", h.acceptScanRequest},
		{"GET /api/v1/scan/{id}/report", h.getScanReport},
		// Without the key, an unknown path looks like any other.
		{"/api/v1/", http.NotFound},
	}
}

// publicRoutes returns the routes that anyone can call. They must not return data.
func (h *handler) publicRoutes() []route {
	return []route{
		{"GET /probe/healthy", h.getHealthy},
		{"GET /probe/ready", h.getReady},
	}
}

// NewHandler returns the handler for all routes of the adapter.
func NewHandler(options Options) (http.Handler, error) {
	if options.Refusals == nil || options.Ready == nil || options.Stopping == nil || options.DatabaseUpdatedAt == nil ||
		options.Enqueuer == nil || options.Store == nil || options.Scanner.Version == "" {
		return nil, errors.New("the API handler needs all of its options")
	}
	h := &handler{Options: options}

	mux := http.NewServeMux()
	for _, route := range h.apiRoutes() {
		protected, err := api.RequireAPIKey(options.Auth, options.Refusals, route.handle)
		if err != nil {
			return nil, err
		}
		mux.Handle(route.pattern, protected)
	}
	for _, route := range h.publicRoutes() {
		mux.Handle(route.pattern, route.handle)
	}
	return mux, nil
}

func (h *handler) getMetadata(res http.ResponseWriter, req *http.Request) {
	properties := map[string]string{
		propertyScannerType: "os-package-vulnerability",
		// Harbor then sends the name and secret of a robot account.
		propertyRegistryAuthType: "Basic",

		"org.label-schema.version":    h.BuildInfo.Version,
		"org.label-schema.build-date": h.BuildInfo.Date,
		"org.label-schema.vcs-ref":    h.BuildInfo.Commit,
		"org.label-schema.vcs":        "https://github.com/container-registry/harbor-scanner-grype",
	}
	if updatedAt, ok := h.DatabaseUpdatedAt(req.Context()); ok {
		properties[propertyDatabaseUpdatedAt] = updatedAt.UTC().Format(time.RFC3339)
	}

	manifests := []string{
		harbor.MimeTypeOCIImageManifest.String(),
		harbor.MimeTypeDockerImageManifestV2.String(),
	}
	h.WriteJSON(res, harbor.ScannerAdapterMetadata{
		Scanner: h.Scanner,
		Capabilities: []harbor.Capability{
			{
				Type:              harbor.CapabilityTypeVulnerability,
				ConsumesMIMETypes: manifests,
				ProducesMIMETypes: []harbor.MIMEType{harbor.MimeTypeSecurityVulnerabilityReport},
			},
			{
				Type:                 harbor.CapabilityTypeSBOM,
				ConsumesMIMETypes:    manifests,
				ProducesMIMETypes:    []harbor.MIMEType{harbor.MimeTypeSecuritySBOMReport},
				AdditionalAttributes: &harbor.CapabilityAttributes{SBOMMediaTypes: harbor.SupportedSBOMMediaTypes},
			},
		},
		Properties: properties,
	}, harbor.MimeTypeMetadata, http.StatusOK)
}

func (h *handler) getHealthy(res http.ResponseWriter, _ *http.Request) {
	res.WriteHeader(http.StatusOK)
}

// getReady logs the reason and does not return it, because anyone can call it.
func (h *handler) getReady(res http.ResponseWriter, req *http.Request) {
	if err := h.Ready(req.Context()); err != nil {
		level := slog.LevelWarn
		if errors.Is(err, ErrStarting) {
			level = slog.LevelDebug
		}
		slog.Log(req.Context(), level, "Readiness check failed", slog.String("err", err.Error()))
		res.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	res.WriteHeader(http.StatusOK)
}
