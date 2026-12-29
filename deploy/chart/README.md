# harbor-scanner-grype

Harbor scanner adapter for Grype (preview).

## Install

The chart is published as an OCI artifact. Where it is published is a property
of the repository that ships it, not of the chart, so substitute the repository
path for `CHART_REPOSITORY` below. Every chart release prints the exact command
in its release notes.

<!-- x-release-please-start-version -->
```sh
helm install harbor-scanner-grype \
  oci://CHART_REPOSITORY/harbor-scanner-grype \
  --version 0.1.0 \
  --values my-values.yaml
```
<!-- x-release-please-end -->

`my-values.yaml` holds at least the [required values](#required-values).

The image tag defaults to the chart's `appVersion`. Set `image.tag` to pin a
different application release.

In the commands below, `NAMESPACE` is the namespace of the release. The Secrets
and the ConfigMap that the values name must be in it.

The pod is ready only when it has a usable vulnerability database. By default,
the first start with a new volume downloads one. `helm install --wait` can reach
its timeout before that is done and report a failed installation. The pod goes
on with the download by itself. On a slow connection, give Helm more time, for
example `--timeout 15m`.

With `grype.offline: true` the pod downloads nothing. It becomes ready after
something else has put a database into its volume.

## Required values

The render fails, with a message that names the value, unless these are set:

- `registry.allowedURLs`: the registries that a scan may contact. Harbor sends
  its internal address if the scanner is registered with "Use internal registry
  address", and its external URL otherwise. For a test, `registry.insecureAllowAny: true`
  allows any registry instead, and then `allowedURLs` must stay empty.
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
kubectl -n NAMESPACE create secret generic grype-redis \
  --from-file=url=redis-url.txt
```

`redis-url.txt` holds one line without a newline at the end, such as
`redis://:PASSWORD@redis:6379/5`.

## Private CA

If the certificate of Harbor comes from a private CA, put the certificate of the
CA into a ConfigMap and name it in `registry.caConfigMap`:

```sh
kubectl -n NAMESPACE create configmap harbor-ca --from-file=ca.crt
```

```yaml
registry:
  caConfigMap: harbor-ca
```

The adapter trusts every certificate in the ConfigMap in addition to the public
CAs. Restart the pods after a change of the ConfigMap.

## Keys

The adapter needs an API key, which Harbor sends with every request, and a key
that encrypts registry credentials in Redis. Both are mounted as files.

`helm install` generates both into two Secrets, and `helm upgrade` keeps them.
If one of these Secrets is deleted, the next upgrade makes a new key: restart
the pods then, and enter a new API key in Harbor.

`helm uninstall` deletes the generated Secrets, so a new installation has a new
API key. Harbor shows the scanner as unhealthy until that key is entered there.

A render without access to the cluster cannot generate keys, because each render
would have other ones. It fails unless both keys come from your own Secrets.
This is the case with `helm template`, a client-side dry run and Argo CD:

```sh
openssl rand -hex 32 | tr -d '\n' > api-key
openssl rand -base64 32 | tr -d '\n' > store-key
kubectl -n NAMESPACE create secret generic grype-keys \
  --from-file=api-key --from-file=store-key
```

```yaml
apiAuth:
  existingSecret: grype-keys
storeEncryption:
  existingSecret: grype-keys
```

The adapter reads the keys at start, so restart the pods after a change. Scans
that are queued during a change of the encryption key fail.

## Registering the scanner in Harbor

The chart does not register the scanner. In Harbor, go to Administration,
Interrogation Services, Scanners, and add a scanner:

- Endpoint: `http://RELEASE-harbor-scanner-grype.NAMESPACE.svc:8080`, or `https` with
  `tls.existingSecret`. The notes that `helm install` prints have the exact URL.
- Authorization: `APIKey`, with the key from the Secret. With
  `apiAuth.existingSecret`, use the command that `helm install` prints in its
  notes, because it reads the Secret and the key that you configured. For the
  Secret of the chart:

```sh
kubectl -n NAMESPACE get secret RELEASE-harbor-scanner-grype-api-key \
  -o jsonpath='{.data.api-key}' | base64 -d
```

## Upgrades and scans

A pod that is deleted or replaced, for example by `helm upgrade`, gives its
running scan 20 seconds to end. A scan that is done by then reaches Harbor as
usual.

A scan that needs longer is canceled. With one replica no pod answers until the
new one is ready, so the scan usually ends with an error in Harbor. Start it
again there.

## Memory

The default memory values were measured with scans of `node:20`, which has about
5700 findings, one scan at a time. The adapter needed up to 666 MiB, not counting
the file cache. With a limit of 1 GiB 4 of 4 scans worked, with 768 MiB 1 of 2,
and with 512 MiB none. The request is therefore 1 GiB, and the limit is 2 GiB.

Larger images need more. More than one scan at a time was not measured. As an
estimate, add 1 GiB to both values for each step of `workerConcurrency` above 1.

The database is about 4 GB and fills the file cache, so the memory use of the
container is often shown close to the limit. The kernel can take that part back.

## Verifying the chart signature

Every released chart is signed keyless with Sigstore from the release workflow,
so there is no key to distribute: the signing identity is the workflow itself.
Substitute the repository path for `CHART_REPOSITORY` and the owning repository
for `OWNER/REPO`; the release notes carry both, filled in, next to the digest
that was signed.

<!-- x-release-please-start-version -->
```sh
cosign verify CHART_REPOSITORY/harbor-scanner-grype:0.1.0 \
  --certificate-identity-regexp '^https://github\.com/OWNER/REPO/\.github/workflows/publish-chart\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```
<!-- x-release-please-end -->

Verify by digest rather than by tag when it matters: a tag can be repointed at
a different artifact after the signature was made.

## What the chart does

- Renders a StatefulSet, a Service and, by default, two Secrets and a
  ServiceAccount.
- Each replica keeps its vulnerability database in a volume of its own. The
  claims stay after `helm uninstall`, so delete them by hand.
- With keys from your own Secrets, nothing is generated at render time, so Argo
  CD and Flux see no drift. CI renders the GitOps scenario twice and fails on
  any difference.
- A closed `values.schema.json` rejects unknown or mistyped values before
  anything reaches the cluster. The exceptions are the values passed straight
  through to Kubernetes, `podSecurityContext`, `securityContext`, `affinity`
  and `tolerations`: they are typed as objects only, so that a Kubernetes
  field the schema predates still works.
- The pod becomes ready when it has a usable vulnerability database. By default,
  the first start downloads about 250 MB, which can take minutes. The liveness
  and startup probes do not depend on the database, so the download never
  restarts the pod.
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
| apiAuth.existingSecret | string | `""` | Name of a Secret with the API key that Harbor sends. If empty, the chart generates a key on the first install and keeps it on upgrades, which needs access to the cluster: set it for Argo CD, Flux with rendered manifests and `helm template`. |
| apiAuth.existingSecretKey | string | `"api-key"` | Key of the API key in `apiAuth.existingSecret`. |
| apiAuth.insecureDisabled | bool | `false` | Insecure, for tests only. Anyone who can reach the port can start scans and read reports. Cannot be combined with `apiAuth.existingSecret`. |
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
| persistence.enabled | bool | `true` | Keep the vulnerability database in a persistent volume. If `false`, each new pod downloads it again into an `emptyDir`. |
| persistence.existingClaim | string | `""` | Name of a claim to use, only with one replica. If empty, each replica gets a claim. |
| persistence.size | string | `"10Gi"` | Size of each claim, or the size limit of the `emptyDir`. The database takes about 4 GB, and an update needs room for a second copy. Kubernetes refuses a change after the installation. |
| persistence.storageClass | string | `""` | Storage class of the claims. Empty means the default class of the cluster, `-` means none. |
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
| registry.caConfigMap | string | `""` | Name of a ConfigMap with the certificate of a private CA, in PEM format. The adapter trusts it in addition to the public CAs, see [Private CA](#private-ca). |
| registry.insecureAllowAny | bool | `false` | Insecure, for tests only. Lets a scan request name any host that the pod can reach. Cannot be combined with `registry.allowedURLs`. |
| replicaCount | int | `1` | Number of replicas. Each one has its own vulnerability database. |
| reports.sizeLimit | string | `"10Gi"` | Size limit of the `emptyDir` for running scans. Each one needs about the unpacked size of its image, and Kubernetes evicts the pod if the total is higher. |
| resources | object | `{"limits":{"memory":"2Gi"},"requests":{"cpu":"50m","memory":"1Gi"}}` | Resource requests and limits. Syft and Grype run in this container. The memory values are for `workerConcurrency: 1`, see [Memory](#memory). |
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
| storeEncryption.existingSecret | string | `""` | Name of a Secret with the key that encrypts registry credentials in Redis: 32 random bytes in base64. If empty, the chart generates it like the API key. |
| storeEncryption.existingSecretKey | string | `"store-key"` | Key of the encryption key in `storeEncryption.existingSecret`. |
| terminationGracePeriodSeconds | int | `40` | Seconds between the stop signal and the kill. The adapter needs up to 29 to finish running scans and to hand out their reports. |
| tls.existingSecret | string | `""` | Name of a Secret of type `kubernetes.io/tls` with the certificate of the API. If empty, the API uses plain HTTP. |
| tolerations | list | `[]` | Tolerations for pod placement. |
| workerConcurrency | int | `1` | Scans that one replica runs at the same time. |
