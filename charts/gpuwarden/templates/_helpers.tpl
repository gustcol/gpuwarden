{{- define "gpuwarden.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* ClusterRoles are not namespaced, so their names carry the namespace. */}}
{{- define "gpuwarden.clusterName" -}}
{{- printf "%s-%s-%s" .root.Release.Namespace (include "gpuwarden.fullname" .root) .component -}}
{{- end -}}

{{- define "gpuwarden.selectorLabels" -}}
app.kubernetes.io/name: {{ default .root.Chart.Name .root.Values.nameOverride | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "gpuwarden.labels" -}}
{{ include "gpuwarden.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .root.Chart.Name .root.Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "gpuwarden.openshift" -}}
{{- if or (eq .Values.platform "openshift") (and (eq .Values.platform "auto") (.Capabilities.APIVersions.Has "security.openshift.io/v1")) -}}
true
{{- end -}}
{{- end -}}

{{- define "gpuwarden.monitoringNamespace" -}}
{{- if .Values.networkPolicy.monitoringNamespace -}}
{{- .Values.networkPolicy.monitoringNamespace -}}
{{- else if include "gpuwarden.openshift" . -}}
openshift-user-workload-monitoring
{{- else -}}
monitoring
{{- end -}}
{{- end -}}

{{/* Takes dict "image" (the values) and "key" (their path, for the error). */}}
{{- define "gpuwarden.image" -}}
{{- if not .image.repository -}}
{{- fail (printf "%s.repository is required. Use ghcr.io/gustcol/gpuwarden with a release tag, or build an image, push it to your registry and set it (see docs/INTEGRATIONS.md)." .key) -}}
{{- end -}}
{{- if .image.digest -}}
{{- printf "%s@%s" .image.repository .image.digest -}}
{{- else if .image.tag -}}
{{- printf "%s:%s" .image.repository .image.tag -}}
{{- else -}}
{{- fail (printf "set %s.digest or %s.tag. The chart has no default image version." .key .key) -}}
{{- end -}}
{{- end -}}

{{- define "gpuwarden.pullSecrets" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "gpuwarden.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end -}}

{{- define "gpuwarden.validate" -}}
{{- if and (or .Values.serviceMonitor.enabled .Values.prometheusRule.enabled) (not .Values.scan.enabled) -}}
{{- fail "serviceMonitor and prometheusRule need scan.enabled=true" -}}
{{- end -}}
{{- if and .Values.agent.hostPID (not .Values.agent.enabled) -}}
{{- fail "agent.hostPID needs agent.enabled=true" -}}
{{- end -}}
{{- if and .Values.agent.appArmorUnconfined (not .Values.agent.hostPID) -}}
{{- fail "agent.appArmorUnconfined needs agent.hostPID=true" -}}
{{- end -}}
{{- end -}}
