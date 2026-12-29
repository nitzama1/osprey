{{- define "osprey-worker.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
The standard Helm idiom: a release already named after the chart is not
prefixed again, so `helm install osprey ...` yields "osprey", not
"osprey-osprey-worker".
*/}}
{{- define "osprey-worker.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "osprey-worker.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "osprey-worker.labels" -}}
app.kubernetes.io/name: {{ include "osprey-worker.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "osprey-worker.selectorLabels" -}}
app.kubernetes.io/name: {{ include "osprey-worker.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "osprey-worker.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "osprey-worker.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "osprey-worker.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}

{{- define "osprey-worker.webhookSecretName" -}}
{{- if .Values.webhooks.existingSecret -}}
{{- .Values.webhooks.existingSecret -}}
{{- else -}}
{{- printf "%s-webhooks" (include "osprey-worker.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "osprey-worker.claimName" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-data" (include "osprey-worker.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/*
Environment shared by both workloads: the webhook URLs come from a Secret rather
than the command line, because argv is readable by anything that can list pods.
*/}}
{{- define "osprey-worker.env" -}}
- name: HOME
  value: /data
{{- if .Values.aws.region }}
- name: AWS_REGION
  value: {{ .Values.aws.region | quote }}
{{- end }}
{{- if or .Values.webhooks.slack .Values.webhooks.existingSecret }}
- name: OSPREY_SLACK_WEBHOOK
  valueFrom:
    secretKeyRef:
      name: {{ include "osprey-worker.webhookSecretName" . }}
      key: slack
      optional: true
{{- end }}
{{- if or .Values.webhooks.teams .Values.webhooks.existingSecret }}
- name: OSPREY_TEAMS_WEBHOOK
  valueFrom:
    secretKeyRef:
      name: {{ include "osprey-worker.webhookSecretName" . }}
      key: teams
      optional: true
{{- end }}
{{- if .Values.aws.credentialsSecret }}
- name: AWS_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ .Values.aws.credentialsSecret }}
      key: AWS_ACCESS_KEY_ID
- name: AWS_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.aws.credentialsSecret }}
      key: AWS_SECRET_ACCESS_KEY
{{- end }}
{{- end -}}

{{/*
Pod hardening applied to both workloads. The worker reads; it never needs to
escalate, own a filesystem, or keep a capability.
*/}}
{{- define "osprey-worker.securityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop:
    - ALL
seccompProfile:
  type: RuntimeDefault
{{- end -}}
