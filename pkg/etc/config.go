// Package etc reads the adapter configuration from environment variables.
package etc

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/caarlos0/env/v11"
)

// maxGrypeTimeout bounds SCANNER_GRYPE_TIMEOUT beyond any real scan. It also
// keeps the TTL derivation from overflowing.
const maxGrypeTimeout = 24 * time.Hour

// BuildInfo describes the adapter binary.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Config is the complete adapter configuration.
type Config struct {
	API             API
	Registry        Registry
	Grype           Grype
	RedisStore      RedisStore
	StoreEncryption StoreEncryption
	JobQueue        JobQueue
	RedisPool       RedisPool
}

// Grype configures how the adapter runs Grype.
type Grype struct {
	// Binary and SyftBinary are paths, or names to look up in PATH.
	Binary     string        `env:"SCANNER_GRYPE_BINARY" envDefault:"grype"`
	SyftBinary string        `env:"SCANNER_SYFT_BINARY" envDefault:"syft"`
	Timeout    time.Duration `env:"SCANNER_GRYPE_TIMEOUT" envDefault:"5m"`
	CacheDir   string        `env:"SCANNER_GRYPE_CACHE_DIR" envDefault:"/home/scanner/.cache/grype"`
	ReportsDir string        `env:"SCANNER_GRYPE_REPORTS_DIR" envDefault:"/home/scanner/.cache/reports"`
	Insecure   bool          `env:"SCANNER_GRYPE_INSECURE" envDefault:"false"`
	// Offline stops the adapter from ever updating the vulnerability DB.
	Offline bool `env:"SCANNER_GRYPE_OFFLINE" envDefault:"false"`
	// DBMaxAge is the age of the vulnerability DB from which scans fail.
	DBMaxAge time.Duration `env:"SCANNER_GRYPE_DB_MAX_AGE" envDefault:"120h"`
	// DBUpdateInterval is the time between two checks for a newer DB.
	DBUpdateInterval time.Duration `env:"SCANNER_GRYPE_DB_UPDATE_INTERVAL" envDefault:"2h"`
	// DebugMode follows SCANNER_LOG_LEVEL when it is not set; see GetConfig.
	DebugMode bool `env:"SCANNER_GRYPE_DEBUG_MODE" envDefault:"false"`
}

// API configures the HTTP server.
type API struct {
	Addr           string        `env:"SCANNER_API_SERVER_ADDR" envDefault:":8080"`
	TLSCertificate string        `env:"SCANNER_API_SERVER_TLS_CERTIFICATE"`
	TLSKey         string        `env:"SCANNER_API_SERVER_TLS_KEY"`
	ClientCAs      []string      `env:"SCANNER_API_SERVER_CLIENT_CAS"`
	ReadTimeout    time.Duration `env:"SCANNER_API_SERVER_READ_TIMEOUT" envDefault:"15s"`
	WriteTimeout   time.Duration `env:"SCANNER_API_SERVER_WRITE_TIMEOUT" envDefault:"15s"`
	IdleTimeout    time.Duration `env:"SCANNER_API_SERVER_IDLE_TIMEOUT" envDefault:"60s"`
	MetricsEnabled bool          `env:"SCANNER_API_SERVER_METRICS_ENABLED" envDefault:"true"`
	Auth           APIAuth
}

// IsTLSEnabled reports whether both the certificate and the key are set.
func (c *API) IsTLSEnabled() bool {
	return c.TLSCertificate != "" && c.TLSKey != ""
}

// RedisStore configures where scan jobs and their reports are kept.
type RedisStore struct {
	Namespace string `env:"SCANNER_STORE_REDIS_NAMESPACE" envDefault:"harbor.scanner.grype:data-store"`
	// ScanJobTTL is derived from the Grype timeout by default; see deriveScanJobTTL.
	ScanJobTTL time.Duration `env:"SCANNER_STORE_REDIS_SCAN_JOB_TTL"`
}

// JobQueue configures the scan job queue.
type JobQueue struct {
	Namespace         string `env:"SCANNER_JOB_QUEUE_REDIS_NAMESPACE" envDefault:"harbor.scanner.grype:job-queue"`
	WorkerConcurrency int    `env:"SCANNER_JOB_QUEUE_WORKER_CONCURRENCY" envDefault:"1"`
}

// RedisPool configures the Redis connection pool.
type RedisPool struct {
	URL               Secret        `env:"SCANNER_REDIS_URL" envDefault:"redis://localhost:6379"`
	MaxActive         int           `env:"SCANNER_REDIS_POOL_MAX_ACTIVE" envDefault:"5"`
	MaxIdle           int           `env:"SCANNER_REDIS_POOL_MAX_IDLE" envDefault:"5"`
	IdleTimeout       time.Duration `env:"SCANNER_REDIS_POOL_IDLE_TIMEOUT" envDefault:"5m"`
	ConnectionTimeout time.Duration `env:"SCANNER_REDIS_POOL_CONNECTION_TIMEOUT" envDefault:"1s"`
	ReadTimeout       time.Duration `env:"SCANNER_REDIS_POOL_READ_TIMEOUT" envDefault:"1s"`
	WriteTimeout      time.Duration `env:"SCANNER_REDIS_POOL_WRITE_TIMEOUT" envDefault:"1s"`
}

// poolHeadroom is the number of connections that the pool keeps for the commands
// of the API and of the scans, besides one connection for each worker.
const poolHeadroom = 4

// LogLevel returns the level named by SCANNER_LOG_LEVEL. An unset or unknown
// value means info.
func LogLevel() slog.Level {
	switch strings.ToLower(os.Getenv("SCANNER_LOG_LEVEL")) {
	case "error":
		return slog.LevelError
	case "warn", "warning":
		return slog.LevelWarn
	case "trace", "debug":
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

// GetConfig reads and validates the configuration.
func GetConfig() (Config, error) {
	var cfg Config
	if err := env.Parse(&cfg); err != nil {
		return cfg, nameVariables(err)
	}

	// Like the env package, treat an empty value as not set.
	if os.Getenv("SCANNER_GRYPE_DEBUG_MODE") == "" {
		cfg.Grype.DebugMode = LogLevel() == slog.LevelDebug
	}

	if cfg.Grype.Timeout <= 0 || cfg.Grype.Timeout > maxGrypeTimeout {
		return cfg, fmt.Errorf("SCANNER_GRYPE_TIMEOUT must be in (0, %s], got %s", maxGrypeTimeout, cfg.Grype.Timeout)
	}
	if cfg.Grype.DBMaxAge <= 0 {
		return cfg, fmt.Errorf("SCANNER_GRYPE_DB_MAX_AGE must be positive, got %s", cfg.Grype.DBMaxAge)
	}
	if cfg.Grype.DBUpdateInterval < time.Minute {
		return cfg, fmt.Errorf("SCANNER_GRYPE_DB_UPDATE_INTERVAL must be at least 1m, got %s", cfg.Grype.DBUpdateInterval)
	}
	if cfg.JobQueue.WorkerConcurrency < 1 {
		return cfg, fmt.Errorf("SCANNER_JOB_QUEUE_WORKER_CONCURRENCY must be at least 1, got %d", cfg.JobQueue.WorkerConcurrency)
	}

	// Each worker waits for scans on a connection of its own. Without more room
	// than that, no other command gets a connection and the adapter never works.
	if cfg.RedisPool.MaxActive > 0 {
		cfg.RedisPool.MaxActive = max(cfg.RedisPool.MaxActive, cfg.JobQueue.WorkerConcurrency+poolHeadroom)
		cfg.RedisPool.MaxIdle = max(cfg.RedisPool.MaxIdle, min(cfg.RedisPool.MaxActive, cfg.JobQueue.WorkerConcurrency+poolHeadroom))
	}

	if cfg.RedisStore.ScanJobTTL <= 0 {
		if cfg.RedisStore.ScanJobTTL < 0 {
			slog.Warn("Ignoring negative SCANNER_STORE_REDIS_SCAN_JOB_TTL, deriving from the Grype timeout",
				slog.Duration("scan_job_ttl", cfg.RedisStore.ScanJobTTL))
		}
		cfg.RedisStore.ScanJobTTL = deriveScanJobTTL(cfg.Grype.Timeout)
	}

	if err := cfg.API.Auth.load(); err != nil {
		return cfg, err
	}
	if err := cfg.Registry.normalize(); err != nil {
		return cfg, err
	}
	if err := cfg.StoreEncryption.load(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// nameVariables returns an error with the name of each variable that env.Parse
// could not read. The error of env.Parse, the cause, only names struct fields.
func nameVariables(cause error) error {
	params, err := env.GetFieldParams(&Config{})
	if err != nil {
		return cause
	}
	var errs []error
	for _, param := range params {
		only := map[string]string{param.Key: os.Getenv(param.Key)}
		err := env.ParseWithOptions(&Config{}, env.Options{Environment: only})
		if parseErr, ok := errors.AsType[env.ParseError](err); ok {
			errs = append(errs, fmt.Errorf("%s: %w", param.Key, parseErr.Err))
		}
	}
	if len(errs) == 0 {
		return cause
	}
	return errors.Join(errs...)
}

// deriveScanJobTTL keeps a job long enough for Harbor to poll its report.
func deriveScanJobTTL(grypeTimeout time.Duration) time.Duration {
	return 2*grypeTimeout + 3*time.Second
}
