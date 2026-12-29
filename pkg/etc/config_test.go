package etc

import (
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type envs map[string]string

func setEnvs(t *testing.T, vars envs) {
	t.Helper()
	for k, v := range vars {
		t.Setenv(k, v)
	}
}

// setRequired sets the variables that have no default, and returns the key files.
func setRequired(t *testing.T) (apiKeyFile, encryptionKeyFile string) {
	t.Helper()
	apiKeyFile = writeFile(t, testAPIKey+"\n")
	encryptionKeyFile = writeFile(t, testEncryptionKeyBase64+"\n")
	// An empty value counts as not set, so the shell of the developer or the CI job
	// cannot change the defaults that the tests expect.
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, "SCANNER_") {
			t.Setenv(name, "")
		}
	}
	setEnvs(t, envs{
		"SCANNER_API_AUTH_API_KEY_FILE":     apiKeyFile,
		"SCANNER_REGISTRY_ALLOWED_URLS":     "https://harbor.example.com",
		"SCANNER_STORE_ENCRYPTION_KEY_FILE": encryptionKeyFile,
	})
	return apiKeyFile, encryptionKeyFile
}

func defaultConfig(apiKeyFile, encryptionKeyFile string) Config {
	return Config{
		API: API{
			Addr:           ":8080",
			ReadTimeout:    15 * time.Second,
			WriteTimeout:   15 * time.Second,
			IdleTimeout:    time.Minute,
			MetricsEnabled: true,
			Auth:           APIAuth{APIKey: testAPIKey, APIKeyFile: apiKeyFile},
		},
		Registry: Registry{AllowedURLs: []string{"https://harbor.example.com:443"}},
		Grype: Grype{
			Binary:           "grype",
			SyftBinary:       "syft",
			Timeout:          5 * time.Minute,
			CacheDir:         "/home/scanner/.cache/grype",
			ReportsDir:       "/home/scanner/.cache/reports",
			DBMaxAge:         120 * time.Hour,
			DBUpdateInterval: 2 * time.Hour,
		},
		RedisStore: RedisStore{
			Namespace:  "harbor.scanner.grype:data-store",
			ScanJobTTL: 10*time.Minute + 3*time.Second,
		},
		StoreEncryption: StoreEncryption{KeyFile: encryptionKeyFile, Key: testEncryptionKey},
		JobQueue: JobQueue{
			Namespace:         "harbor.scanner.grype:job-queue",
			WorkerConcurrency: 1,
		},
		RedisPool: RedisPool{
			URL:               "redis://localhost:6379",
			MaxActive:         5,
			MaxIdle:           5,
			IdleTimeout:       5 * time.Minute,
			ConnectionTimeout: time.Second,
			ReadTimeout:       time.Second,
			WriteTimeout:      time.Second,
		},
	}
}

func TestLogLevel(t *testing.T) {
	for value, expected := range map[string]slog.Level{
		"":        slog.LevelInfo,
		"unknown": slog.LevelInfo,
		"info":    slog.LevelInfo,
		"error":   slog.LevelError,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"DEBUG":   slog.LevelDebug,
		"trace":   slog.LevelDebug,
	} {
		t.Run("level "+value, func(t *testing.T) {
			t.Setenv("SCANNER_LOG_LEVEL", value)
			assert.Equal(t, expected, LogLevel())
		})
	}
}

func TestGetConfig_Defaults(t *testing.T) {
	apiKeyFile, encryptionKeyFile := setRequired(t)
	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.Equal(t, defaultConfig(apiKeyFile, encryptionKeyFile), cfg)
	assert.False(t, cfg.API.IsTLSEnabled())
}

func TestGetConfig_OverridesEveryOption(t *testing.T) {
	_, encryptionKeyFile := setRequired(t)
	setEnvs(t, envs{
		"SCANNER_API_SERVER_ADDR":            ":4200",
		"SCANNER_API_SERVER_TLS_CERTIFICATE": "/certs/tls.crt",
		"SCANNER_API_SERVER_TLS_KEY":         "/certs/tls.key",
		"SCANNER_API_SERVER_CLIENT_CAS":      "/certs/ca1.crt,/certs/ca2.crt",
		"SCANNER_API_SERVER_READ_TIMEOUT":    "1h",
		"SCANNER_API_SERVER_WRITE_TIMEOUT":   "2m",
		"SCANNER_API_SERVER_IDLE_TIMEOUT":    "3m10s",
		"SCANNER_API_SERVER_METRICS_ENABLED": "false",

		"SCANNER_API_AUTH_API_KEY":      testAPIKey,
		"SCANNER_API_AUTH_API_KEY_FILE": "",
		"SCANNER_REGISTRY_ALLOWED_URLS": "http://core:8080,https://harbor.example.com",

		"SCANNER_GRYPE_BINARY":             "/opt/grype",
		"SCANNER_SYFT_BINARY":              "/opt/syft",
		"SCANNER_GRYPE_TIMEOUT":            "15m30s",
		"SCANNER_GRYPE_CACHE_DIR":          "/data/grype",
		"SCANNER_GRYPE_REPORTS_DIR":        "/data/reports",
		"SCANNER_GRYPE_INSECURE":           "true",
		"SCANNER_GRYPE_OFFLINE":            "true",
		"SCANNER_GRYPE_DEBUG_MODE":         "true",
		"SCANNER_GRYPE_DB_MAX_AGE":         "72h",
		"SCANNER_GRYPE_DB_UPDATE_INTERVAL": "30m",

		"SCANNER_STORE_REDIS_NAMESPACE":        "store.ns",
		"SCANNER_STORE_REDIS_SCAN_JOB_TTL":     "2h45m15s",
		"SCANNER_JOB_QUEUE_REDIS_NAMESPACE":    "job-queue.ns",
		"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY": "4",

		"SCANNER_REDIS_URL":                     "redis://harbor-redis:6379",
		"SCANNER_REDIS_POOL_MAX_ACTIVE":         "10",
		"SCANNER_REDIS_POOL_MAX_IDLE":           "8",
		"SCANNER_REDIS_POOL_IDLE_TIMEOUT":       "3m",
		"SCANNER_REDIS_POOL_CONNECTION_TIMEOUT": "2s",
		"SCANNER_REDIS_POOL_READ_TIMEOUT":       "4s",
		"SCANNER_REDIS_POOL_WRITE_TIMEOUT":      "5s",
	})

	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.True(t, cfg.API.IsTLSEnabled())
	assert.Equal(t, Config{
		API: API{
			Addr:           ":4200",
			TLSCertificate: "/certs/tls.crt",
			TLSKey:         "/certs/tls.key",
			ClientCAs:      []string{"/certs/ca1.crt", "/certs/ca2.crt"},
			ReadTimeout:    time.Hour,
			WriteTimeout:   2 * time.Minute,
			IdleTimeout:    3*time.Minute + 10*time.Second,
			Auth:           APIAuth{APIKey: testAPIKey},
		},
		Registry: Registry{AllowedURLs: []string{"http://core:8080", "https://harbor.example.com:443"}},
		Grype: Grype{
			Binary:           "/opt/grype",
			SyftBinary:       "/opt/syft",
			DBMaxAge:         72 * time.Hour,
			DBUpdateInterval: 30 * time.Minute,
			Timeout:          15*time.Minute + 30*time.Second,
			CacheDir:         "/data/grype",
			ReportsDir:       "/data/reports",
			Insecure:         true,
			Offline:          true,
			DebugMode:        true,
		},
		RedisStore:      RedisStore{Namespace: "store.ns", ScanJobTTL: 2*time.Hour + 45*time.Minute + 15*time.Second},
		StoreEncryption: StoreEncryption{KeyFile: encryptionKeyFile, Key: testEncryptionKey},
		JobQueue:        JobQueue{Namespace: "job-queue.ns", WorkerConcurrency: 4},
		RedisPool: RedisPool{
			URL:               "redis://harbor-redis:6379",
			MaxActive:         10,
			MaxIdle:           8,
			IdleTimeout:       3 * time.Minute,
			ConnectionTimeout: 2 * time.Second,
			ReadTimeout:       4 * time.Second,
			WriteTimeout:      5 * time.Second,
		},
	}, cfg)
}

func TestGetConfig_DerivedValues(t *testing.T) {
	testCases := []struct {
		name          string
		envs          envs
		expectedDebug bool
		expectedTTL   time.Duration
	}{
		{"debug log level enables debug mode", envs{"SCANNER_LOG_LEVEL": "debug"}, true, 603 * time.Second},
		{"explicit debug mode wins over log level", envs{"SCANNER_LOG_LEVEL": "debug", "SCANNER_GRYPE_DEBUG_MODE": "false"}, false, 603 * time.Second},
		{"TTL follows the timeout", envs{"SCANNER_GRYPE_TIMEOUT": "10m"}, false, 1203 * time.Second},
		{"explicit TTL wins", envs{"SCANNER_GRYPE_TIMEOUT": "10m", "SCANNER_STORE_REDIS_SCAN_JOB_TTL": "1h"}, false, time.Hour},
		{"zero TTL is derived", envs{"SCANNER_STORE_REDIS_SCAN_JOB_TTL": "0"}, false, 603 * time.Second},
		{"negative TTL is derived", envs{"SCANNER_STORE_REDIS_SCAN_JOB_TTL": "-5m"}, false, 603 * time.Second},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			setEnvs(t, tc.envs)
			cfg, err := GetConfig()
			require.NoError(t, err)
			assert.Equal(t, tc.expectedDebug, cfg.Grype.DebugMode)
			assert.Equal(t, tc.expectedTTL, cfg.RedisStore.ScanJobTTL)
		})
	}
}

// Each worker holds a connection while it waits for a scan.
func TestGetConfig_PoolFitsTheWorkers(t *testing.T) {
	for workers, expected := range map[string]int{"1": 5, "5": 9, "20": 24} {
		setRequired(t)
		setEnvs(t, envs{"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY": workers})
		cfg, err := GetConfig()
		require.NoError(t, err)
		assert.Equal(t, expected, cfg.RedisPool.MaxActive, workers)
		assert.Equal(t, expected, cfg.RedisPool.MaxIdle, workers)
	}

	setRequired(t)
	setEnvs(t, envs{"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY": "5", "SCANNER_REDIS_POOL_MAX_ACTIVE": "50", "SCANNER_REDIS_POOL_MAX_IDLE": "7"})
	cfg, err := GetConfig()
	require.NoError(t, err)
	assert.Equal(t, 50, cfg.RedisPool.MaxActive)
	assert.Equal(t, 9, cfg.RedisPool.MaxIdle)
}

func TestGetConfig_Errors(t *testing.T) {
	testCases := []struct{ name, key, value, expected string }{
		{"zero timeout", "SCANNER_GRYPE_TIMEOUT", "0", "SCANNER_GRYPE_TIMEOUT must be in (0, 24h0m0s], got 0s"},
		{"negative timeout", "SCANNER_GRYPE_TIMEOUT", "-2s", "SCANNER_GRYPE_TIMEOUT must be in (0, 24h0m0s], got -2s"},
		{"timeout over the limit", "SCANNER_GRYPE_TIMEOUT", "25h", "SCANNER_GRYPE_TIMEOUT must be in (0, 24h0m0s], got 25h0m0s"},
		{"timeout without unit", "SCANNER_GRYPE_TIMEOUT", "300", `SCANNER_GRYPE_TIMEOUT: unable to parse duration: time: missing unit in duration "300"`},
		{"zero DB age", "SCANNER_GRYPE_DB_MAX_AGE", "0", "SCANNER_GRYPE_DB_MAX_AGE must be positive, got 0s"},
		{"short DB update interval", "SCANNER_GRYPE_DB_UPDATE_INTERVAL", "59s", "SCANNER_GRYPE_DB_UPDATE_INTERVAL must be at least 1m, got 59s"},
		{"zero concurrency", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "0", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got 0"},
		{"negative concurrency", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "-1", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got -1"},
		{"concurrency is not a number", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY", "many", "SCANNER_JOB_QUEUE_WORKER_CONCURRENCY: "},
		{"offline is not a boolean", "SCANNER_GRYPE_OFFLINE", "maybe", "SCANNER_GRYPE_OFFLINE: "},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setRequired(t)
			t.Setenv(tc.key, tc.value)
			_, err := GetConfig()
			require.ErrorContains(t, err, tc.expected)
		})
	}
}

func TestGetConfig_NamesEveryUnreadableVariable(t *testing.T) {
	setRequired(t)
	setEnvs(t, envs{"SCANNER_REDIS_POOL_IDLE_TIMEOUT": "5", "SCANNER_API_SERVER_IDLE_TIMEOUT": "soon"})
	_, err := GetConfig()
	require.EqualError(t, err, `SCANNER_API_SERVER_IDLE_TIMEOUT: unable to parse duration: time: invalid duration "soon"
SCANNER_REDIS_POOL_IDLE_TIMEOUT: unable to parse duration: time: missing unit in duration "5"`)
}
