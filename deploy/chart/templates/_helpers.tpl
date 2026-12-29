{{/*
Helper names are generic on purpose: `task bootstrap` rewrites Chart.yaml's
name, and a define named after the chart would go stale without breaking.
*/}}
{{- define "harbor-scanner-grype.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified resource name, truncated to the 63 character DNS label limit.
*/}}
{{- define "harbor-scanner-grype.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "harbor-scanner-grype.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels land in the immutable StatefulSet selector, so they must never
gain a value that changes between upgrades, such as the chart version.
*/}}
{{- define "harbor-scanner-grype.selectorLabels" -}}
app.kubernetes.io/name: {{ include "harbor-scanner-grype.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "harbor-scanner-grype.labels" -}}
helm.sh/chart: {{ include "harbor-scanner-grype.chart" . }}
{{ include "harbor-scanner-grype.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{- if or (hasKey . "app.kubernetes.io/name") (hasKey . "app.kubernetes.io/instance") }}
{{- /* Repeating a selector key here emits it twice: the pod labels then no
longer match the immutable StatefulSet selector and the API server rejects the
release. Fail while the message can still name the cause. */}}
{{- fail "commonLabels must not set app.kubernetes.io/name or app.kubernetes.io/instance: they are the StatefulSet selector" }}
{{- end }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "harbor-scanner-grype.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "harbor-scanner-grype.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "harbor-scanner-grype.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/*
The environment of the adapter, without extraEnv. validate.yaml reads the names
back from here, so extraEnv cannot set one of them a second time.
*/}}
{{- define "harbor-scanner-grype.env" -}}
- name: SCANNER_LOG_LEVEL
  value: {{ .Values.logLevel | quote }}
- name: SCANNER_API_SERVER_ADDR
  value: {{ printf ":%d" (int .Values.service.targetPort) | quote }}
{{- if .Values.apiAuth.insecureDisabled }}
- name: SCANNER_API_AUTH_INSECURE_DISABLED
  value: "true"
{{- else }}
- name: SCANNER_API_AUTH_API_KEY_FILE
  value: /etc/harbor-scanner-grype/api-key
{{- end }}
{{- if .Values.tls.existingSecret }}
- name: SCANNER_API_SERVER_TLS_CERTIFICATE
  value: /etc/harbor-scanner-grype/tls.crt
- name: SCANNER_API_SERVER_TLS_KEY
  value: /etc/harbor-scanner-grype/tls.key
{{- end }}
- name: SCANNER_STORE_ENCRYPTION_KEY_FILE
  value: /etc/harbor-scanner-grype/store-key
{{- if .Values.registry.insecureAllowAny }}
- name: SCANNER_REGISTRY_INSECURE_ALLOW_ANY
  value: "true"
{{- else }}
- name: SCANNER_REGISTRY_ALLOWED_URLS
  value: {{ join "," .Values.registry.allowedURLs | quote }}
{{- end }}
{{- if .Values.registry.caConfigMap }}
{{- /* A directory is read next to the public CAs of the image. SSL_CERT_FILE would replace them. */}}
- name: SSL_CERT_DIR
  value: /etc/harbor-scanner-grype-ca
{{- end }}
- name: SCANNER_REDIS_URL
  {{- if .Values.redis.existingSecret }}
  valueFrom:
    secretKeyRef:
      name: {{ .Values.redis.existingSecret | quote }}
      key: {{ .Values.redis.existingSecretKey | quote }}
  {{- else }}
  value: {{ .Values.redis.url | quote }}
  {{- end }}
- name: SCANNER_JOB_QUEUE_WORKER_CONCURRENCY
  value: {{ .Values.workerConcurrency | quote }}
- name: SCANNER_GRYPE_TIMEOUT
  value: {{ .Values.grype.timeout | quote }}
- name: SCANNER_GRYPE_OFFLINE
  value: {{ .Values.grype.offline | quote }}
- name: SCANNER_GRYPE_DB_MAX_AGE
  value: {{ .Values.grype.dbMaxAge | quote }}
- name: SCANNER_GRYPE_DB_UPDATE_INTERVAL
  value: {{ .Values.grype.dbUpdateInterval | quote }}
{{- end -}}

{{- define "harbor-scanner-grype.apiKeySecretName" -}}
{{- .Values.apiAuth.existingSecret | default (printf "%s-api-key" (include "harbor-scanner-grype.fullname" .)) -}}
{{- end -}}

{{- define "harbor-scanner-grype.apiKeySecretKey" -}}
{{- ternary .Values.apiAuth.existingSecretKey "api-key" (ne .Values.apiAuth.existingSecret "") -}}
{{- end -}}

{{- define "harbor-scanner-grype.storeKeySecretName" -}}
{{- .Values.storeEncryption.existingSecret | default (printf "%s-store-key" (include "harbor-scanner-grype.fullname" .)) -}}
{{- end -}}

{{/*
A Secret with a generated key. The key of a Secret that is in the cluster stays
as it is. Without a cluster, each render would have another key, so that fails.
A list lookup tells the two apart: it is empty only without a cluster.
Parameters: root, name, key, generated, value (the value that names a Secret).
*/}}
{{- define "harbor-scanner-grype.keySecret" -}}
{{- $namespace := .root.Release.Namespace -}}
{{- $content := .generated | b64enc -}}
{{- with lookup "v1" "Secret" $namespace .name -}}
{{- $content = get (.data | default dict) $.key -}}
{{- if not $content -}}
{{- fail (printf "Secret %s has no key %s: restore it, or delete the Secret to get a new key" $.name $.key) -}}
{{- end -}}
{{- else -}}
{{- if not (lookup "v1" "Secret" $namespace "") -}}
{{- fail (printf "%s is required when the chart is rendered without access to the cluster: a generated key would change with every render" .value) -}}
{{- end -}}
{{- end -}}
apiVersion: v1
kind: Secret
metadata:
  name: {{ .name }}
  labels:
    {{- include "harbor-scanner-grype.labels" .root | nindent 4 }}
type: Opaque
data:
  {{ .key }}: {{ $content | quote }}
{{- end -}}
