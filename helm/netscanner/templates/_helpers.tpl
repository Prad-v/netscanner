{{- define "netscanner.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "netscanner.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "netscanner.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "netscanner.labels" -}}
app.kubernetes.io/name: {{ include "netscanner.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}
