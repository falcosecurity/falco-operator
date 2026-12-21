#!/usr/bin/env bash
# Wait until a log line appears, at least MIN_COUNT times, in one container of every pod of a
# namespace that is not being deleted, failing as soon as another line shows up in any of them.
# Env vars:
#   NAMESPACE:       Namespace of the pods.
#   CONTAINER:       Container name to read logs from.
#   PATTERN:         Fixed string every pod must log (matched with grep -F).
#   ABSENT_PATTERN:  Optional. Fixed string no pod may log (matched with grep -F).
#   MIN_COUNT:       How many lines with PATTERN every pod must log. Default: 1.
#   MAX_RETRIES:     How many times to poll each pod. Default: 120.
#   RETRY_DELAY:     Seconds between polls. Default: 1.
set -o errexit
set -o nounset
set -o pipefail

NAMESPACE="${NAMESPACE}"
CONTAINER="${CONTAINER}"
PATTERN="${PATTERN}"
ABSENT_PATTERN="${ABSENT_PATTERN:-}"
MIN_COUNT="${MIN_COUNT:-1}"
MAX_RETRIES="${MAX_RETRIES:-120}"
RETRY_DELAY="${RETRY_DELAY:-1}"

fail() {
  jq -n --arg message "$1" '{status: "failure", message: $message}'
  exit 1
}

# A pod on its way out, as during a rollout, is not one that has to log anything.
PODS=$(kubectl get pods -n "$NAMESPACE" -o json |
  jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name')
[ -n "$PODS" ] || fail "no pods found in $NAMESPACE"

for POD in $PODS; do
  FOUND=false
  for _ in $(seq 1 "$MAX_RETRIES"); do
    # A container that is still starting has no logs to give yet: that is one more try.
    LOGS=$(kubectl logs -n "$NAMESPACE" "$POD" -c "$CONTAINER" 2>/dev/null) || LOGS=""
    if [ -n "$ABSENT_PATTERN" ] && grep -qF -- "$ABSENT_PATTERN" <<<"$LOGS"; then
      fail "$POD ($CONTAINER) logged: $ABSENT_PATTERN"
    fi
    COUNT=$(grep -cF -- "$PATTERN" <<<"$LOGS" || true)
    if [ "$COUNT" -ge "$MIN_COUNT" ]; then
      FOUND=true
      break
    fi
    sleep "$RETRY_DELAY"
  done
  [ "$FOUND" = true ] || fail "$POD ($CONTAINER) logged fewer than $MIN_COUNT times: $PATTERN"
done

jq -n '{status: "success"}'
