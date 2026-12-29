{{/*
Expand the name of the chart.
*/}}
{{- define "timedgate-connector.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "timedgate-connector.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "timedgate-connector.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to all resources.
*/}}
{{- define "timedgate-connector.commonLabels" -}}
helm.sh/chart: {{ include "timedgate-connector.chart" . }}
app.kubernetes.io/part-of: timedgate-connector
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels for the VPC Connector workload.
*/}}
{{- define "timedgate-connector.connectorSelectorLabels" -}}
app.kubernetes.io/name: {{ include "timedgate-connector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: connector
{{- end }}

{{/*
Full labels for the VPC Connector workload.
*/}}
{{- define "timedgate-connector.connectorLabels" -}}
{{ include "timedgate-connector.commonLabels" . }}
{{ include "timedgate-connector.connectorSelectorLabels" . }}
{{- end }}

{{/*
Selector labels for the isolated guacd workload.
*/}}
{{- define "timedgate-connector.guacdSelectorLabels" -}}
app.kubernetes.io/name: {{ printf "%s-guacd" (include "timedgate-connector.name" .) | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: guacd
{{- end }}

{{/*
Full labels for the isolated guacd workload.
*/}}
{{- define "timedgate-connector.guacdLabels" -}}
{{ include "timedgate-connector.commonLabels" . }}
{{ include "timedgate-connector.guacdSelectorLabels" . }}
{{- end }}

{{/*
Connector ServiceAccount name.
*/}}
{{- define "timedgate-connector.connectorServiceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "timedgate-connector.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Isolated guacd ServiceAccount name.
*/}}
{{- define "timedgate-connector.guacdServiceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (printf "%s-guacd" (include "timedgate-connector.fullname" .) | trunc 63 | trimSuffix "-") .Values.serviceAccount.guacdName }}
{{- else }}
{{- default "default" .Values.serviceAccount.guacdName }}
{{- end }}
{{- end }}

{{/*
Connector container image reference (prefers immutable SHA-256 digest when pinned).
*/}}
{{- define "timedgate-connector.connectorImage" -}}
{{- if .Values.connector.image.digest }}
{{- if .Values.connector.image.tag }}
{{- printf "%s:%s@%s" .Values.connector.image.repository .Values.connector.image.tag .Values.connector.image.digest }}
{{- else }}
{{- printf "%s@%s" .Values.connector.image.repository .Values.connector.image.digest }}
{{- end }}
{{- else }}
{{- printf "%s:%s" .Values.connector.image.repository (default .Chart.AppVersion .Values.connector.image.tag) }}
{{- end }}
{{- end }}

{{/*
guacd container image reference (prefers immutable SHA-256 digest when pinned).
*/}}
{{- define "timedgate-connector.guacdImage" -}}
{{- if .Values.guacd.image.digest }}
{{- if .Values.guacd.image.tag }}
{{- printf "%s:%s@%s" .Values.guacd.image.repository .Values.guacd.image.tag .Values.guacd.image.digest }}
{{- else }}
{{- printf "%s@%s" .Values.guacd.image.repository .Values.guacd.image.digest }}
{{- end }}
{{- else }}
{{- printf "%s:%s" .Values.guacd.image.repository (default "1.6.0" .Values.guacd.image.tag) }}
{{- end }}
{{- end }}
