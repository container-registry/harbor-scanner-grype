package app

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/alicebob/miniredis/v2/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/etc"
	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
	"github.com/container-registry/harbor-scanner-grype/pkg/http/api"
)

const (
	apiKey        = "api-key-0123456789-0123456789-01"
	robotPassword = "r0b0t-s3cret"
)

// adapter is a running adapter with an in-memory Redis server and stand-ins for
// Syft and Grype.
type adapter struct {
	url     string
	backend *miniredis.Miniredis
	logs    *bytes.Buffer // Read it only after stop.
	// hold makes Syft wait until the file is deleted.
	hold   string
	cancel context.CancelFunc
	done   chan error
}

// setEnvironment sets the variables for an adapter that can start.
func setEnvironment(t *testing.T) (a adapter) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), mode))
		return path
	}
	testdata, err := filepath.Abs("../grype/testdata")
	require.NoError(t, err)
	a.hold = filepath.Join(dir, "hold")
	status := fmt.Sprintf(`{"built": %q, "valid": true}`, time.Now().Add(-time.Hour).Format(time.RFC3339))
	grype := write("grype", `#!/bin/sh
case "$*" in
"version -o json") echo '{"version": "0.124.0"}' ;;
"db check -o json") echo '{"updateAvailable": false}' ;;
"db status -o json") echo '`+status+`' ;;
sbom:*) exec /bin/cat '`+testdata+`/grype-debian.json' ;;
*) echo "unexpected: $*" >&2; exit 98 ;;
esac
`, 0o700)
	syft := write("syft", `#!/bin/sh
while [ -e '`+a.hold+`' ]; do /bin/sleep 0.05; done
exec /bin/cat '`+testdata+`/syft-debian.json'
`, 0o700)

	a.backend = miniredis.RunT(t)
	// The in-memory server does not have this command.
	a.backend.Server().SetPreHook(func(peer *server.Peer, cmd string, _ ...string) bool {
		if cmd != "COMMAND" {
			return false
		}
		peer.WriteLen(1)
		peer.WriteLen(1)
		peer.WriteBulk("xautoclaim")
		return true
	})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, listener.Close())
	a.url = "http://" + listener.Addr().String()

	for name, value := range map[string]string{
		"SCANNER_API_SERVER_ADDR":           listener.Addr().String(),
		"SCANNER_API_AUTH_API_KEY":          apiKey,
		"SCANNER_REGISTRY_ALLOWED_URLS":     "https://core.harbor.domain",
		"SCANNER_STORE_ENCRYPTION_KEY_FILE": write("store-key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32)), 0o600),
		"SCANNER_REDIS_URL":                 "redis://:redis-s3cret@" + a.backend.Addr(),
		"SCANNER_GRYPE_BINARY":              grype,
		"SCANNER_SYFT_BINARY":               syft,
		"SCANNER_GRYPE_CACHE_DIR":           filepath.Join(dir, "db"),
		"SCANNER_GRYPE_REPORTS_DIR":         filepath.Join(dir, "reports"),
	} {
		t.Setenv(name, value)
	}
	a.backend.RequireAuth("redis-s3cret")
	return a
}

// startAdapter runs an adapter until the end of the test and waits until it is ready.
func startAdapter(t *testing.T) adapter {
	t.Helper()
	a := setEnvironment(t)
	a.logs = &bytes.Buffer{}
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(a.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	config, err := etc.GetConfig()
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	a.cancel, a.done = cancel, make(chan error, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		a.done <- Run(ctx, config, etc.BuildInfo{Version: "1.2.3"})
	}()
	t.Cleanup(func() {
		cancel()
		<-stopped
	})
	require.Eventually(t, func() bool {
		res, err := http.Get(a.url + "/probe/ready")
		if err != nil {
			return false
		}
		_ = res.Body.Close()
		return res.StatusCode == http.StatusOK
	}, 10*time.Second, 20*time.Millisecond)
	return a
}

// call sends a request and returns the status and the body of the response.
func (a adapter) call(t *testing.T, method, path, key, accept, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, a.url+path, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Accept", accept)
	if key != "" {
		req.Header.Set(api.HeaderAPIKey, key)
	}
	// A report that is not ready redirects to itself.
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	content, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	return res.StatusCode, string(content)
}

func scanRequest(registryURL string) string {
	return fmt.Sprintf(`{
		"registry": {"url": %q, "authorization": "Basic %s"},
		"artifact": {"repository": "library/debian", "digest": "sha256:%s", "mime_type": "application/vnd.oci.image.manifest.v1+json"}
	}`, registryURL, base64.StdEncoding.EncodeToString([]byte("robot:"+robotPassword)), strings.Repeat("a", 64))
}

// startScan requests a scan and returns the path of its report.
func (a adapter) startScan(t *testing.T) string {
	t.Helper()
	code, body := a.call(t, http.MethodPost, "/api/v1/scan", apiKey, "", scanRequest("https://core.harbor.domain"))
	require.Equal(t, http.StatusAccepted, code, body)
	var response harbor.ScanResponse
	require.NoError(t, json.Unmarshal([]byte(body), &response))
	return "/api/v1/scan/" + response.ID + "/report"
}

func TestRun(t *testing.T) {
	a := startAdapter(t)
	mimeType := harbor.MimeTypeSecurityVulnerabilityReport.String()

	code, body := a.call(t, http.MethodGet, "/api/v1/metadata", apiKey, "", "")
	assert.Equal(t, http.StatusOK, code)
	assert.Contains(t, body, `"version":"0.124.0"`)
	assert.Contains(t, body, "vulnerability-database-updated-at")

	code, _ = a.call(t, http.MethodPost, "/api/v1/scan", "", "", scanRequest("https://core.harbor.domain"))
	assert.Equal(t, http.StatusUnauthorized, code)
	code, _ = a.call(t, http.MethodPost, "/api/v1/scan", apiKey, "", scanRequest("https://other.example.com"))
	assert.Equal(t, http.StatusUnprocessableEntity, code)

	path := a.startScan(t)
	require.Eventually(t, func() bool {
		code, body = a.call(t, http.MethodGet, path, apiKey, mimeType, "")
		return code != http.StatusFound
	}, 10*time.Second, 20*time.Millisecond)
	require.Equal(t, http.StatusOK, code, body)
	var report harbor.ScanReport
	require.NoError(t, json.Unmarshal([]byte(body), &report))
	assert.Len(t, report.Vulnerabilities, 3)
	assert.Equal(t, "0.124.0", report.Scanner.Version)

	a.cancel()
	require.NoError(t, receive(t, a.done))
	robot := base64.StdEncoding.EncodeToString([]byte("robot:" + robotPassword))
	for _, secret := range []string{apiKey, robotPassword, robot, "redis-s3cret", "kkkkkkkk"} {
		assert.NotContains(t, a.logs.String(), secret)
	}
	assert.Contains(t, a.logs.String(), "[redacted]")
	assert.NotContains(t, a.logs.String(), "there is no usable vulnerability database")
}

func TestRun_StopWaitsForTheScan(t *testing.T) {
	a := startAdapter(t)
	require.NoError(t, os.WriteFile(a.hold, nil, 0o600))
	path := a.startScan(t)
	workspaces := func() int {
		matches, err := filepath.Glob(filepath.Join(filepath.Dir(a.hold), "reports", "*", "syft.out"))
		require.NoError(t, err)
		return len(matches)
	}
	require.Eventually(t, func() bool { return workspaces() == 1 }, 10*time.Second, 10*time.Millisecond)

	a.cancel()
	code, body := a.call(t, http.MethodPost, "/api/v1/scan", apiKey, "", scanRequest("https://core.harbor.domain"))
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.JSONEq(t, `{"error": {"message": "the adapter is stopping, start the scan again later"}}`, body)
	for _, open := range []string{"/api/v1/metadata", "/probe/healthy", "/probe/ready"} {
		code, _ = a.call(t, http.MethodGet, open, apiKey, "", "")
		assert.Equal(t, http.StatusOK, code, open)
	}
	mimeType := harbor.MimeTypeSecurityVulnerabilityReport.String()
	code, _ = a.call(t, http.MethodGet, path, apiKey, mimeType, "")
	assert.Equal(t, http.StatusFound, code)
	assert.Empty(t, a.done)

	// Harbor asks again after 5 seconds. The scan has normally ended long before,
	// but on a slow machine it can need all the time that a stop gives it.
	require.NoError(t, os.Remove(a.hold))
	time.Sleep(5 * time.Second)
	require.Eventually(t, func() bool {
		code, body = a.call(t, http.MethodGet, path, apiKey, mimeType, "")
		return code != http.StatusFound
	}, scanTimeout, 20*time.Millisecond)
	assert.Equal(t, http.StatusOK, code, body)
	require.NoError(t, receive(t, a.done))
	_, err := net.Dial("tcp", strings.TrimPrefix(a.url, "http://"))
	require.Error(t, err, "the API is closed")

	assert.Zero(t, workspaces())
	id := strings.Split(path, "/")[4]
	var reports int
	for _, key := range a.backend.Keys() {
		if strings.Contains(key, id) {
			reports++
			assert.Positive(t, a.backend.TTL(key), "%s: only an acknowledged scan has an expiry", key)
		}
	}
	assert.Equal(t, 2, reports, "the job and its report")
}

// bodyFunc is a request body that calls the function before its first byte.
type bodyFunc struct {
	io.Reader
	before func()
}

func (b *bodyFunc) Read(p []byte) (int, error) {
	if b.before != nil {
		b.before()
		b.before = nil
	}
	return b.Reader.Read(p)
}

// A request can arrive before the stop and end after it. Its scan must not get
// into the queue then, because no worker is left to run it.
func TestRun_StopRefusesAScanThatIsStillBeingSent(t *testing.T) {
	a := startAdapter(t)
	body := &bodyFunc{Reader: strings.NewReader(scanRequest("https://core.harbor.domain")), before: func() {
		a.cancel()
		// The API closes its port after the workers have stopped.
		assert.Eventually(t, func() bool {
			conn, err := net.Dial("tcp", strings.TrimPrefix(a.url, "http://"))
			if err == nil {
				_ = conn.Close()
			}
			return err != nil
		}, 2*time.Second, 5*time.Millisecond)
	}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, a.url+"/api/v1/scan", body)
	require.NoError(t, err)
	req.Header.Set(api.HeaderAPIKey, apiKey)
	// The client sends the body only when the handler starts to read it.
	req.Header.Set("Expect", "100-continue")
	client := http.Client{Transport: &http.Transport{ExpectContinueTimeout: time.Minute, DisableKeepAlives: true}}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = res.Body.Close() }()
	assert.Equal(t, http.StatusServiceUnavailable, res.StatusCode)
	require.NoError(t, receive(t, a.done))
	for _, key := range a.backend.Keys() {
		assert.NotContains(t, key, ":scan-job:", "no scan is stored")
		if strings.HasSuffix(key, ":stream:v1:scan_artifact") {
			entries, err := a.backend.Stream(key)
			require.NoError(t, err)
			assert.Empty(t, entries, "no scan is queued")
		}
	}
}

func TestRun_StartErrors(t *testing.T) {
	testCases := []struct {
		name     string
		change   func(*etc.Config)
		expected string
	}{
		{"Redis URL", func(c *etc.Config) { c.RedisPool.URL = "http://localhost" }, "SCANNER_REDIS_URL: invalid redis URL scheme"},
		{"no Redis", func(c *etc.Config) { c.RedisPool.URL = "redis://127.0.0.1:1" }, "checking the commands of the Redis server"},
		{"no Grype", func(c *etc.Config) { c.Grype.Binary = "/does/not/exist" }, "/does/not/exist"},
		{"not Grype", func(c *etc.Config) { c.Grype.Binary = c.Grype.SyftBinary }, "asking Grype for its version"},
		{"half of TLS", func(c *etc.Config) { c.API.TLSKey = "/tls.key" }, "SCANNER_API_SERVER_TLS_CERTIFICATE"},
		{"address", func(c *etc.Config) { c.API.Addr = "127.0.0.1:-1" }, "serving the API"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setEnvironment(t)
			config, err := etc.GetConfig()
			require.NoError(t, err)
			tc.change(&config)
			require.ErrorContains(t, Run(t.Context(), config, etc.BuildInfo{}), tc.expected)
		})
	}
}
