#!/usr/bin/env bash
# Read the permission bits of an installed file on every matching Falco pod.
# Success requires the same mode on all pods; it is printed in octal, as `stat -c %a` does.
# Read through the netshoot container, where the Falco of the test mounts the artifact
# directories too (see _step_templates/apply-assert-falco.yaml).
# Env vars:
#   NAMESPACE:  Namespace of the Falco pod.
#   FALCO_NAME: Value of app.kubernetes.io/name label on the Falco pod.
#   FILE_PATH:  Exact path to the file inside the netshoot container.
set -o errexit
set -o nounset
set -o pipefail

MAX_RETRIES="${MAX_RETRIES:-180}"
RETRY_DELAY="${RETRY_DELAY:-1}"
LAST_ERROR="no attempts made"

for ATTEMPT in $(seq 1 "$MAX_RETRIES"); do
  if ! PODS=$(kubectl get pods -n "${NAMESPACE:?}" -l "app.kubernetes.io/name=${FALCO_NAME:?}" \
      -o jsonpath='{.items[*].metadata.name}' 2>&1) || [ -z "$PODS" ]; then
    LAST_ERROR="no pod found: $PODS"
    sleep "$RETRY_DELAY"
    continue
  fi
  MODES=""
  for POD in $PODS; do
    if ! MODE=$(kubectl exec -n "$NAMESPACE" "$POD" -c netshoot -- stat -c %a "${FILE_PATH:?}" 2>&1); then
      LAST_ERROR="stat failed on pod $POD: $MODE"
      MODES=""
      break
    fi
    MODES="${MODES:+$MODES }$MODE"
  done
  if [ -n "$MODES" ]; then
    DISTINCT=$(printf '%s\n' $MODES | sort -u)
    if [ "$(printf '%s\n' "$DISTINCT" | wc -l)" -eq 1 ]; then
      jq -n --arg mode "$DISTINCT" --arg file "$FILE_PATH" --arg pods "$PODS" --argjson attempt "$ATTEMPT" \
        '{status: "success", mode: $mode, file: $file, pods: $pods, attempt: $attempt}'
      exit 0
    fi
    LAST_ERROR="mode differs between pods: $MODES"
  fi
  sleep "$RETRY_DELAY"
done

jq -n --arg message "$LAST_ERROR after $MAX_RETRIES attempts" --arg file "$FILE_PATH" \
  '{status: "failure", message: $message, file: $file}'
exit 1
