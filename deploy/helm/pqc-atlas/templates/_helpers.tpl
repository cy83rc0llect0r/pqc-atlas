{{- define "pqc-atlas.name" -}}pqc-atlas{{- end -}}

{{- define "pqc-atlas.fullname" -}}
{{- if contains "pqc-atlas" .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}{{- else -}}{{ printf "%s-pqc-atlas" .Release.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "pqc-atlas.labels" -}}
app.kubernetes.io/name: {{ include "pqc-atlas.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "pqc-atlas.selector" -}}
app.kubernetes.io/name: {{ include "pqc-atlas.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "pqc-atlas.claim" -}}
{{- if .Values.persistence.existingClaim -}}{{ .Values.persistence.existingClaim }}{{- else -}}{{ include "pqc-atlas.fullname" . }}-data{{- end -}}
{{- end -}}
