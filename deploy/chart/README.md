# harbor-scanner-grype

Harbor scanner adapter for Grype.

## Install

The chart is published as an OCI artifact. Where it is published is a property
of the repository that ships it, not of the chart, so substitute the repository
path for `CHART_REPOSITORY` below. Every chart release prints the exact command
in its release notes.

<!-- x-release-please-start-version -->
```sh
helm install harbor-scanner-grype \
  oci://CHART_REPOSITORY/harbor-scanner-grype \
  --version 0.0.0 \
  --values my-values.yaml
```
<!-- x-release-please-end -->

`my-values.yaml` holds at least the [required values](#required-values).

The image tag defaults to the chart's `appVersion`. Set `image.tag` to pin a
different application release.

## Required values

The render fails, with a message that names the value, unless these are set:

- `registry.allowedURLs`: the registries that a scan may contact. Harbor sends
  its internal address if the scanner is registered with "Use internal registry
  address", and its external URL otherwise.
- `redis.existingSecret`: a Secret with the URL of a Redis server, which the
  chart does not install. `redis.url` takes a URL without credentials instead.

```yaml
registry:
  allowedURLs:
    - https://harbor.example.com
redis:
  existingSecret: grype-redis
```

```sh
kubectl create secret generic grype-redis --from-file=url=redis-url.txt
```

`redis-url.txt` holds one line without a newline at the end, such as
`redis://:PASSWORD@redis:6379/5`.

## Verifying the chart signature

Every released chart is signed keyless with Sigstore from the release workflow,
so there is no key to distribute: the signing identity is the workflow itself.
Substitute the repository path for `CHART_REPOSITORY` and the owning repository
for `OWNER/REPO`; the release notes carry both, filled in, next to the digest
that was signed.

<!-- x-release-please-start-version -->
```sh
cosign verify CHART_REPOSITORY/harbor-scanner-grype:0.0.0 \
  --certificate-identity-regexp '^https://github\.com/OWNER/REPO/\.github/workflows/publish-chart\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
<!-- x-release-please-end -->

Verify by digest rather than by tag when it matters: a tag can be repointed at
a different artifact after the signature was made.

## What the chart does

- Renders a Deployment, a Service and, by default, a ServiceAccount.
- Nothing is generated at render time, so Argo CD and Flux see no drift. CI
  renders the GitOps scenario twice and fails on any difference.
- A closed `values.schema.json` rejects unknown or mistyped values before
  anything reaches the cluster. The exceptions are the values passed straight
  through to Kubernetes, `podSecurityContext`, `securityContext`, `affinity`
  and `tolerations`: they are typed as objects only, so that a Kubernetes
  field the schema predates still works.
- The pod becomes ready when the vulnerability database is there. The first
  start downloads about 250 MB, which can take minutes. The liveness and startup
  probes do not depend on the database, so the download never restarts the pod.
- The defaults satisfy the restricted Pod Security Standard.

Adding a value means touching three places: `values.yaml` (with a `# --`
helm-docs comment), `values.schema.json`, and a test under `tests/`. Then run
`task helm:docs` to regenerate this file.

## Maintainers

| Name | Email | Url |
| ---- | ------ | --- |
| Vadim Bauer | <security@8gears.com> |  |

## Requirements

Kubernetes: `>=1.28.0-0`

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| affinity | object | `{}` | Affinity rules for pod placement. |
| commonLabels | object | `{}` | Labels added to every resource. |
| extraEnv | list | `[]` | Extra environment variables for the container, as a list of EnvVar objects. A variable that the chart sets itself is refused. |
| fullnameOverride | string | `""` | Override the fully qualified resource name. |
| grype.dbMaxAge | string | `"120h"` | Largest age of the vulnerability database. With an older one, the pod is not ready and scans fail. |
| grype.dbUpdateInterval | string | `"2h"` | Time between two checks for a newer vulnerability database, at least `1m`. |
| grype.offline | bool | `false` | Never download the vulnerability database. Something else must then keep the database in the cache volume current. |
| grype.timeout | string | `"5m"` | Time limit for one scan, including the pull of the image. At most `24h`. |
| image.pullPolicy | string | `"IfNotPresent"` | Image pull policy. |
| image.repository | string | `"ghcr.io/container-registry/harbor-scanner-grype"` | Image repository. Rewritten by `task bootstrap`. |
| image.tag | string | `""` | Image tag. Defaults to the chart's appVersion. |
| imagePullSecrets | list | `[]` | Names of image pull Secrets in the release namespace. |
| livenessProbe.enabled | bool | `true` | Enable the HTTP liveness probe. |
| livenessProbe.failureThreshold | int | `3` | Failed liveness probes before the container is restarted. |
| livenessProbe.initialDelaySeconds | int | `0` | Seconds before the first liveness probe. |
| livenessProbe.path | string | `"/probe/healthy"` | Path the liveness probe requests on the container port. |
| livenessProbe.periodSeconds | int | `10` | Seconds between liveness probes. |
| logLevel | string | `"info"` | Log level: `error`, `warn`, `info` or `debug`. |
| nameOverride | string | `""` | Override the chart name used in resource names. |
| nodeSelector | object | `{}` | Node selector for pod placement. |
| podAnnotations | object | `{}` | Annotations added to the pod. |
| podSecurityContext | object | `{"fsGroup":65532,"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}` | Pod security context. The defaults satisfy the restricted Pod Security Standard. |
| readinessProbe.enabled | bool | `true` | Enable the HTTP readiness probe. It fails while there is no current vulnerability database, which takes minutes on the first start. |
| readinessProbe.failureThreshold | int | `3` | Failed readiness probes before the pod gets no more requests. |
| readinessProbe.initialDelaySeconds | int | `0` | Seconds before the first readiness probe. |
| readinessProbe.path | string | `"/probe/ready"` | Path the readiness probe requests on the container port. |
| readinessProbe.periodSeconds | int | `10` | Seconds between readiness probes. |
| redis.existingSecret | string | `""` | Name of a Secret with the Redis URL. Required, unless `redis.url` is set. |
| redis.existingSecretKey | string | `"url"` | Key of the URL in `redis.existingSecret`. |
| redis.url | string | `""` | Redis URL without credentials, for example `redis://redis:6379/5`. It is visible in the pod, so a URL with a password belongs in `redis.existingSecret`. |
| registry.allowedURLs | list | `[]` | Registries that a scan may contact, each as `scheme://host[:port]`. Required. List the URL that Harbor sends in its scan requests: the internal address of Harbor if the scanner is registered with "Use internal registry address", else the external URL. |
| registry.insecureAllowAny | bool | `false` | Insecure, for tests only. Lets a scan request name any host that the pod can reach. Cannot be combined with `registry.allowedURLs`. |
| replicaCount | int | `1` | Number of replicas. |
| resources | object | `{"limits":{"memory":"128Mi"},"requests":{"cpu":"50m","memory":"64Mi"}}` | Resource requests and limits. Set on purpose: the pack's linters fail on unset resources. |
| securityContext | object | `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true}` | Container security context. The defaults satisfy the restricted Pod Security Standard. |
| service.port | int | `8080` | Service port. |
| service.targetPort | int | `8080` | Port on which the adapter listens. |
| service.type | string | `"ClusterIP"` | Service type. |
| serviceAccount.annotations | object | `{}` | Annotations for the ServiceAccount, for example a cloud IAM binding. |
| serviceAccount.automountServiceAccountToken | bool | `false` | Mount the API token into the pod. The adapter does not talk to the API server. |
| serviceAccount.create | bool | `true` | Create a ServiceAccount for the workload. |
| serviceAccount.name | string | `""` | Name of the ServiceAccount. Defaults to the release fullname when created, `default` otherwise. |
| startupProbe.enabled | bool | `true` | Enable the HTTP startup probe. It does not wait for the vulnerability database. |
| startupProbe.failureThreshold | int | `30` | Failed startup probes before the container is restarted. |
| startupProbe.initialDelaySeconds | int | `0` | Seconds before the first startup probe. |
| startupProbe.path | string | `"/probe/healthy"` | Path the startup probe requests on the container port. |
| startupProbe.periodSeconds | int | `2` | Seconds between startup probes. |
| tolerations | list | `[]` | Tolerations for pod placement. |
| workerConcurrency | int | `1` | Scans that one replica runs at the same time. From 5 on, also raise `SCANNER_REDIS_POOL_MAX_ACTIVE` through `extraEnv`. |
