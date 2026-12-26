# harbor-scanner-grype

Harbor Scanner Adapter for Grype

## Status

The adapter is not released and cannot scan an image yet. This repository has its HTTP API, its scan queue and its
configuration, but the program does not start them, so there is nothing to install. The configuration below
describes the code as it is now and can change before the first release.

## Configuration

The adapter is configured with environment variables. An empty variable counts as not set. Durations have a unit,
such as `90s`, `5m` or `2h`. Lists are separated by commas, without spaces.

### Required settings

The adapter refuses its configuration, with a message that names the variable, unless these three are set.
The first two can be replaced by an [insecure switch](#insecure-switches), which is only for tests.

1. An API key, which every caller of `/api/v1` must send in the `X-ScannerAdapter-API-Key` header. It has at least
   32 characters, all of them printable ASCII without spaces. Put it in a file and name the file in
   `SCANNER_API_AUTH_API_KEY_FILE`, or put the key itself in `SCANNER_API_AUTH_API_KEY`. Setting both is an error.

   ```bash
   openssl rand -hex 32 > api-key
   ```

2. The registries that a scan may contact, in `SCANNER_REGISTRY_ALLOWED_URLS`. Each entry is a scheme, a host and an
   optional port, for example `https://harbor.example.com,http://core:8080`. Paths, credentials and wildcards are
   errors. The list needs the URL that Harbor sends in its scan requests, which is the internal address of Harbor if
   the scanner is registered with "Use internal registry address". A request for any other registry gets a 422.

3. A key that encrypts registry credentials in Redis, in a file named by `SCANNER_STORE_ENCRYPTION_KEY_FILE`. The file
   holds 32 random bytes in base64. All replicas of the adapter need the same key. After a change of the key, scans
   that are still queued fail and must be started again.

   ```bash
   openssl rand -base64 32 > store-key
   ```

The user that runs the adapter must be able to read both files, and nobody else should.

### All settings

| Variable | Default | Meaning |
|----------|---------|---------|
| `SCANNER_LOG_LEVEL` | `info` | `error`, `warn`, `info` or `debug`. `warning` and `trace` are accepted for `warn` and `debug`. Any other value means `info`. |
| `SCANNER_API_SERVER_ADDR` | `:8080` | Address on which the API listens. |
| `SCANNER_API_SERVER_TLS_CERTIFICATE` | none | PEM file with the TLS certificate. Needs the TLS key too. Without both, the API uses plain HTTP. |
| `SCANNER_API_SERVER_TLS_KEY` | none | PEM file with the TLS key. |
| `SCANNER_API_SERVER_CLIENT_CAS` | none | List of PEM files with CA certificates. If set, every client needs a certificate from one of these CAs, in addition to the API key. Needs TLS. |
| `SCANNER_API_SERVER_READ_TIMEOUT` | `15s` | Time limit for reading a request. |
| `SCANNER_API_SERVER_WRITE_TIMEOUT` | `15s` | Time limit for writing a response. |
| `SCANNER_API_SERVER_IDLE_TIMEOUT` | `60s` | Time after which an idle connection is closed. |
| `SCANNER_API_SERVER_METRICS_ENABLED` | `true` | Not used yet. There is no metrics endpoint. |
| `SCANNER_API_AUTH_API_KEY` | none | The API key. Required, unless the key comes from a file. |
| `SCANNER_API_AUTH_API_KEY_FILE` | none | File with the API key. One newline at the end is ignored. |
| `SCANNER_API_AUTH_INSECURE_DISABLED` | `false` | Turns the API key check off. See [Insecure switches](#insecure-switches). |
| `SCANNER_REGISTRY_ALLOWED_URLS` | none | List of registries that a scan may contact. Required. |
| `SCANNER_REGISTRY_INSECURE_ALLOW_ANY` | `false` | Allows every registry. See [Insecure switches](#insecure-switches). |
| `SCANNER_STORE_ENCRYPTION_KEY_FILE` | none | File with the key for registry credentials in Redis. Required. One newline at the end is ignored. |
| `SCANNER_STORE_REDIS_NAMESPACE` | `harbor.scanner.grype:data-store` | Prefix of the Redis keys for scan jobs and reports. |
| `SCANNER_STORE_REDIS_SCAN_JOB_TTL` | twice the Grype timeout plus 3 seconds | Time for which a finished or failed job and its report stay in Redis. With the default Grype timeout this is `10m3s`. |
| `SCANNER_JOB_QUEUE_REDIS_NAMESPACE` | `harbor.scanner.grype:job-queue` | Prefix of the Redis keys for the scan queue. |
| `SCANNER_JOB_QUEUE_WORKER_CONCURRENCY` | `1` | Number of scans that one replica runs at the same time. At least 1. |
| `SCANNER_REDIS_URL` | `redis://localhost:6379` | Redis server or Sentinel group. See [Redis](#redis). |
| `SCANNER_REDIS_POOL_MAX_ACTIVE` | `5` | Largest number of open connections. An idle worker waits for scans on a connection of its own, so keep this above the worker concurrency. |
| `SCANNER_REDIS_POOL_MAX_IDLE` | `5` | Largest number of idle connections. |
| `SCANNER_REDIS_POOL_IDLE_TIMEOUT` | `5m` | Time after which an idle connection is closed. |
| `SCANNER_REDIS_POOL_CONNECTION_TIMEOUT` | `1s` | Time limit for opening a connection. |
| `SCANNER_REDIS_POOL_READ_TIMEOUT` | `1s` | Time limit for reading a reply. |
| `SCANNER_REDIS_POOL_WRITE_TIMEOUT` | `1s` | Time limit for sending a command. |
| `SCANNER_GRYPE_TIMEOUT` | `5m` | Time limit for a scan, more than zero and at most `24h`. For now it only sets the default of `SCANNER_STORE_REDIS_SCAN_JOB_TTL`. |
| `SCANNER_GRYPE_CACHE_DIR` | `/home/scanner/.cache/grype` | Not used yet. Directory for the vulnerability database. |
| `SCANNER_GRYPE_REPORTS_DIR` | `/home/scanner/.cache/reports` | Not used yet. Directory for the files of running scans. |
| `SCANNER_GRYPE_INSECURE` | `false` | Not used yet. Turns off the verification of the TLS certificate of the registry. |
| `SCANNER_GRYPE_OFFLINE` | `false` | Not used yet. Stops all updates of the vulnerability database. |
| `SCANNER_GRYPE_DEBUG_MODE` | `true` with log level `debug`, else `false` | Not used yet. Debug output of Grype. |

### Redis

The queue needs Redis 6.2 or a compatible server with the `XAUTOCLAIM` command. `SCANNER_REDIS_URL` has one of these
forms, and `rediss` or `rediss+sentinel` in place of the scheme turns TLS on:

```text
redis://user:password@host:port/db-number
redis+sentinel://user:password@host1:port1,host2:port2/monitor-name/db-number
```

Reserved characters in the password must be percent-encoded.

Registry credentials are encrypted before they go to Redis, and they are kept there only while a scan is queued or
running. There is one exception: a queue entry that no worker can process, for example because its job was evicted
from Redis, moves to a quarantine hash for inspection. It stays there, with the credential still encrypted, until
somebody deletes it. The hash is the queue namespace followed by `:stream:v1:scan_artifact:quarantine`.

### Insecure switches

Both switches are for tests on a private network. Each one logs a warning at start and then every hour, and it
cannot be combined with the setting that it replaces.

- `SCANNER_API_AUTH_INSECURE_DISABLED=true` accepts requests without an API key. Anyone who can reach the port can
  start scans and read reports.
- `SCANNER_REGISTRY_INSECURE_ALLOW_ANY=true` accepts every registry. A scan request can then make the adapter connect
  to any host that it can reach, including internal services.

### Refused requests in the log

A request with a missing or wrong API key, or for a registry that is not allowed, is logged as a warning with the
address of the caller. Each address gets at most one line per reason and minute, and the next line has the number of
requests that were left out.

The address is the one of the network connection. The adapter ignores `X-Forwarded-For` on purpose, because a caller
can put anything in it. Behind a proxy, all callers therefore count as one source.

## Development

```bash
task setup    # install the pinned tools and the git hooks
task check    # run the gates CI runs
task --list   # everything else
```

The Helm chart lives in `deploy/chart`; `task helm:ci` runs its whole quality gate.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Repository automation is documented in
[docs/repo-automation.md](docs/repo-automation.md), and the release process in [docs/RELEASES.md](docs/RELEASES.md).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
