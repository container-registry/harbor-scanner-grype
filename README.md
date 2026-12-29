# harbor-scanner-grype

Harbor Scanner Adapter for Grype

## Status

The adapter is a preview and is not released yet. The program serves the scanner API of Harbor and scans images.
`task image` builds a container image that has Syft and Grype in it, but no image is published. The Helm chart in
`deploy/chart` deploys the adapter; it has been installed on one test cluster, made with kind. The configuration below
can change before the first release.

The adapter has been tried with one Harbor, built from the main branch of
[container-registry/container-registry](https://github.com/container-registry/container-registry). It pulled images
over TLS with the robot account that Harbor creates for a scan, and Harbor showed the vulnerability reports and stored
the SBOMs.

## Running the adapter

Build the program with `go build -o harbor-scanner-grype .`. It needs the `grype` and `syft` programs, a Redis server
and the [required settings](#required-settings). It takes no arguments, except `-version`, which prints the version.

If a setting is missing or wrong, the program logs the name of the variable and ends with exit code 1. It does the same
if it cannot reach Redis or run Grype at start.

| Path | Meaning |
|------|---------|
| `/probe/healthy` | 200 while the program runs. |
| `/probe/ready` | 200 if Redis delivers scans and the vulnerability database is not too old, else 503. The reason is in the log. |

The first start downloads the vulnerability database, and the adapter is not ready until that is done. With
`SCANNER_GRYPE_OFFLINE=true` it becomes ready within a minute after a database is in the cache directory. A later start
uses the database that is already there while it looks for a newer one.

### Without a usable database

The adapter is not ready while the vulnerability database is missing, damaged or older than `SCANNER_GRYPE_DB_MAX_AGE`.
What Harbor users notice depends on what the platform does with an adapter that is not ready:

- Kubernetes sends no requests to a pod whose readiness probe fails. If no other replica is ready, Harbor cannot reach
  the adapter. Harbor then shows the scanner as unhealthy, and scans cannot start. This includes SBOM scans,
  although they do not need the database.
- Without such a platform, requests still arrive, and the adapter accepts them. A vulnerability scan fails with the
  reason that the database cannot be used, and an SBOM scan works. While a database is being downloaded, all scans wait.

Both cases have been tried with Harbor. On Kubernetes, the adapter was started for the first time without a way to the
host of the database. The pod stayed not ready and was not restarted, Harbor showed the scanner as unhealthy, and it
refused a vulnerability scan. After the host was back, the pod became ready by itself within five minutes. The second
case was tried with no database and with one that was too old.

### Database for a site without internet

With `SCANNER_GRYPE_OFFLINE=true` the adapter downloads nothing, so somebody has to bring the database as a file. On a
computer with internet, ask Grype for the address of the newest one. `IMAGE` is the name of the adapter image:

```bash
podman run --rm --entrypoint grype "$IMAGE" db list
```

Download the file behind `DB URL` as `grype-db.tar.zst`, for example with `curl -fL -o grype-db.tar.zst "<DB URL>"`. It
has about 240 MB. Then compare it with `Checksum`. Put the whole value in place of `<Checksum>`, with its `sha256:`. The
command prints `grype-db.tar.zst: OK` if they are the same:

```bash
echo "<Checksum>  grype-db.tar.zst" | sed 's/^sha256://' | sha256sum -c
```

Take the file to the site and import it from its directory into the database volume of the adapter, here `grype-db`.
This takes a few minutes:

```bash
podman run --rm --network none --entrypoint grype -e GRYPE_DB_CACHE_DIR=/home/scanner/.cache/grype \
  -v grype-db:/home/scanner/.cache/grype -v ./grype-db.tar.zst:/in/grype-db.tar.zst:ro,Z \
  "$IMAGE" db import /in/grype-db.tar.zst
```

On a host that enforces SELinux, `Z` gives the file a label that lets the container read it. On other hosts it changes
nothing.

A running adapter uses the new database without a restart. Repeat this before the database is older than
`SCANNER_GRYPE_DB_MAX_AGE`, 5 days by default. After that, vulnerability scans fail, and the scan log in Harbor says
`the vulnerability database was built 1 week ago (max allowed age is 5 days)`, with the real age and limit.

### Stopping

From SIGTERM or SIGINT on, the adapter refuses new scans with status 503. Running scans get up to 20 seconds to end.
Reports, metadata and the probes stay available during that time and for 6 seconds after the end of the last scan.
Harbor asks for a report every 5 seconds, so its next request still gets the result. Then the API closes, and open
requests get up to 3 seconds. A scan that is canceled after the 20 seconds has no report, so the API does not stay open
for it. If no scan is running and none has just ended, the adapter stops at once.

The longest stop takes 29 seconds. Give the container at least 40 seconds before it is killed, because the default of
Docker and Podman is only 10. In a Compose file this is `stop_grace_period: 40s`. A restart from the command line does
not read the Compose file, so give it the time there: `podman restart -t 40`. The Helm chart sets 40 seconds.

A scan that needs more than the 20 seconds is canceled and stays in the queue. Its next run begins about a minute after
the cancellation, not right after the start of the adapter. If the adapter starts later than that, the run begins after
the start. The canceled run counts as one of the three attempts that a scan gets. A scan that was still waiting in the
queue usually begins right after the start.

Harbor asks for the report every 5 seconds until the scan ends. If the adapter is back before Harbor finds it away,
Harbor gets the result of the second run, after that minute and the full time of the scan. If Harbor cannot reach the
adapter while it waits, it fails the scan and deletes the robot account of that scan. The second run then cannot pull
the image, so start the scan again in Harbor.

A second signal ends the program at once.

### Memory

The adapter, Syft and Grype run in one container. Scans of `node:20`, an image with about 5700 findings, needed up to
666 MiB, one scan at a time. With a memory limit of 1 GiB 4 of 4 scans worked, with 768 MiB 1 of 2, and with 512 MiB
none. Plan for at least 1 GiB, and more for larger images or a higher `SCANNER_JOB_QUEUE_WORKER_CONCURRENCY`. The Helm
chart requests 1 GiB and sets a limit of 2 GiB.

The files of the database fill the file cache, so a graph of the container memory often shows a value close to the
limit. The numbers above leave that cache out.

If Syft or Grype is killed, the scan fails with a reason that names memory. If the whole adapter is killed during a
scan, it tries the scan again about a minute later, up to three attempts in all. A scan that still fails has a reason
that says how often the adapter stopped, and that it was restarted or ran out of memory.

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
   errors. The list needs the URL that Harbor sends in its scan requests. This is the external URL of Harbor, or its
   internal address if "Use internal registry address" is set on the scanner in Harbor. Scheme, host and port must all
   match. A request for any other registry gets a 422, and the scan fails in Harbor. The scan log in Harbor then says
   that the registry is not in `SCANNER_REGISTRY_ALLOWED_URLS`.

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
| `SCANNER_API_SERVER_TLS_CERTIFICATE` | none | PEM file with the TLS certificate. Set it together with the TLS key: with only one of them, the adapter does not start. Without both, the API uses plain HTTP. |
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
| `SCANNER_REDIS_POOL_MAX_ACTIVE` | `5` | Largest number of open connections. Each worker waits for scans on a connection of its own, so the adapter raises this to the worker concurrency plus 4 if it is lower. A `max_active_conns` in the URL of a single Redis server wins over this and is not raised. |
| `SCANNER_REDIS_POOL_MAX_IDLE` | `5` | Largest number of idle connections. Raised in the same way, up to the largest number of open connections. |
| `SCANNER_REDIS_POOL_IDLE_TIMEOUT` | `5m` | Time after which an idle connection is closed. |
| `SCANNER_REDIS_POOL_CONNECTION_TIMEOUT` | `1s` | Time limit for opening a connection. |
| `SCANNER_REDIS_POOL_READ_TIMEOUT` | `1s` | Time limit for reading a reply. |
| `SCANNER_REDIS_POOL_WRITE_TIMEOUT` | `1s` | Time limit for sending a command. |
| `SCANNER_GRYPE_TIMEOUT` | `5m` | Time limit for a scan, more than zero and at most `24h`. It covers the pull of the image and all reports of the scan. A scan that takes longer fails. |
| `SCANNER_GRYPE_BINARY` | `grype` | The Grype program, as a path or as a name to look up in `PATH`. |
| `SCANNER_SYFT_BINARY` | `syft` | The Syft program, as a path or as a name to look up in `PATH`. |
| `SCANNER_GRYPE_CACHE_DIR` | `/home/scanner/.cache/grype` | Directory for the vulnerability database, which needs about 4 GB, and room for a second copy during an update. |
| `SCANNER_GRYPE_REPORTS_DIR` | `/home/scanner/.cache/reports` | Directory for the files of running scans. Each scan needs about the unpacked size of the image. Two adapters must not share it, because an adapter deletes old scan directories in it at start. |
| `SCANNER_GRYPE_INSECURE` | `false` | Turns off the verification of the TLS certificate of the registry. |
| `SCANNER_GRYPE_OFFLINE` | `false` | Stops all updates of the vulnerability database. Somebody else must then keep the database in the cache directory current. See [Database for a site without internet](#database-for-a-site-without-internet). |
| `SCANNER_GRYPE_DB_MAX_AGE` | `120h` | Largest age of the vulnerability database, more than zero. With an older one, or without one, vulnerability scans fail. |
| `SCANNER_GRYPE_DB_UPDATE_INTERVAL` | `2h` | Time between two checks for a newer vulnerability database, at least `1m`. An update waits for the running scans, and new scans wait for the update. |
| `SCANNER_GRYPE_DEBUG_MODE` | `true` with log level `debug`, else `false` | Logs the debug output of Syft and Grype, without the registry credentials. |

Syft and Grype do not get the environment of the adapter. The exceptions are `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`,
also in lower case, and `SSL_CERT_FILE` and `SSL_CERT_DIR`, which name the CA certificates to trust.

### Private CA for the registry

If the certificate of the registry comes from a private CA, make a PEM file with the certificate of that CA and the
public CA certificates. The public ones are needed to download the vulnerability database. Mount the file into the
container, readable for user 65532, and name it in `SSL_CERT_FILE`:

```yaml
environment:
  SSL_CERT_FILE: /run/certs/ca-bundle.crt
volumes:
  - ./ca-bundle.crt:/run/certs/ca-bundle.crt:ro
```

Without the CA, scans fail, and the scan log in Harbor says that the TLS certificate of the registry cannot be verified.

### Redis

The queue needs Redis 6.2 or a compatible server with the `XAUTOCLAIM` command. `SCANNER_REDIS_URL` has one of these
forms, and `rediss` or `rediss+sentinel` in place of the scheme turns TLS on:

```text
redis://user:password@host:port/db-number
redis+sentinel://user:password@host1:port1,host2:port2/monitor-name/db-number
```

Reserved characters in the password must be percent-encoded.

Registry credentials are encrypted before they go to Redis, and they are kept there only while a scan is queued or
running. A queue entry that no worker can process, for example because its job was evicted from Redis, moves to a
quarantine hash for inspection. The entry there has no credential. It holds the reason and, if the queue entry could be
decoded, the scan ID, the report type and the image. Redis deletes the hash 7 days after the last entry was added. The
hash is the queue namespace followed by `:stream:v1:scan_artifact:quarantine`.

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

## What a scan reports

Syft reads the packages of the image, and Grype looks them up in its vulnerability database. The report covers
packages of the operating system and of programming languages. Vulnerabilities without a fix are in it too.

A vulnerability has its CVE id if there is one, because the CVE allowlists of Harbor work on that id. The id of the
original advisory, such as a GHSA, is then in the vendor attributes, and its URL is in the links. An advisory without a
CVE is reported under its own id.

An advisory of a Linux distribution can cover several CVEs. The report has one item for each of them, so that each one
can be found and allowlisted by its id. The total can therefore be higher than the number of matches that Grype itself
prints for the same image, for example with Oracle Linux and Amazon Linux.

Harbor shows the severity Negligible as None, in its summary and in the list of vulnerabilities. An image with such
findings is therefore not free of vulnerabilities.

The CVSS3 column of Harbor shows the score and the database that the score comes from, such as `nvd`, `github` or
`debian`. It is empty for a vulnerability without a score of CVSS version 3. Findings that Harbor stored from a build of
the adapter without this score keep an empty column, also after a new scan. To fill it, delete the scanner in Harbor,
register it again and repeat the scans. The results that Harbor has from this scanner are lost with that.

A scan fails with a reason, and does not show an image without vulnerabilities, in these cases:

- The image has packages of an operating system that is not recognized, or of a release for which the database has no
  data. An example is openSUSE Leap 15.6. An SBOM can still be made for such an image.
- The artifact is not a container image, for example a Helm chart or a signature.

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
