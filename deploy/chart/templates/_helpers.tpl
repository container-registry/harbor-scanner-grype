{{/*
Helper names are generic on purpose: `task bootstrap` rewrites Chart.yaml's
name, and a define named after the chart would go stale without breaking.
*/}}
{{- define "app.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Fully qualified resource name, truncated to the 63 character DNS label limit.
*/}}
{{- define "app.fullname" -}}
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

{{- define "app.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Selector labels land in the immutable Deployment selector, so they must never
gain a value that changes between upgrades, such as the chart version.
*/}}
{{- define "app.selectorLabels" -}}
app.kubernetes.io/name: {{ include "app.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "app.labels" -}}
helm.sh/chart: {{ include "app.chart" . }}
{{ include "app.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{- if or (hasKey . "app.kubernetes.io/name") (hasKey . "app.kubernetes.io/instance") }}
{{- /* Repeating a selector key here emits it twice: the pod labels then no
longer match the immutable Deployment selector and the API server rejects the
release. Fail while the message can still name the cause. */}}
{{- fail "commonLabels must not set app.kubernetes.io/name or app.kubernetes.io/instance: they are the Deployment selector" }}
{{- end }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "app.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "app.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "app.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}

{{/*
The environment of the adapter, without extraEnv. validate.yaml reads the names
back from here, so extraEnv cannot set one of them a second time.
*/}}
{{- define "app.env" -}}
- name: SCANNER_LOG_LEVEL
  value: {{ .Values.logLevel | quote }}
- name: SCANNER_API_SERVER_ADDR
  value: {{ printf ":%d" (int .Values.service.targetPort) | quote }}
{{- if .Values.registry.insecureAllowAny }}
- name: SCANNER_REGISTRY_INSECURE_ALLOW_ANY
  value: "true"
{{- else }}
- name: SCANNER_REGISTRY_ALLOWED_URLS
  value: {{ join "," .Values.registry.allowedURLs | quote }}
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
