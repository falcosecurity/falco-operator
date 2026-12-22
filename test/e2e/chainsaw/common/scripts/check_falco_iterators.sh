#!/usr/bin/env bash
# Check, on every pod of a namespace, that Falco uses BPF iterators if and only if it runs in the
# root PID namespace of the host. A hostPID pod does not when the node is itself a container, as
# with kind. Falco only exports the iterator counters while it uses iterators. In the root PID
# namespace the nodes need Linux 5.18 or later, or the process iterator this looks at never runs.
# Env vars:
#   NAMESPACE:    Namespace of the pods.
#   MAX_RETRIES:  How many times to poll each pod. Default: 60.
#   RETRY_DELAY:  Seconds between polls. Default: 1.
set -o errexit
set -o nounset
set -o pipefail

NAMESPACE="${NAMESPACE}"
MAX_RETRIES="${MAX_RETRIES:-60}"
RETRY_DELAY="${RETRY_DELAY:-1}"

# PID_NS_INIT_INO in the kernel's include/uapi/linux/nsfs.h, which Falco compares with as well.
ROOT_PID_NS="pid:[4026531836]"
COUNTER="falcosecurity_scap_n_evts_task_total"

fail() {
  jq -n --arg message "$1" '{status: "failure", message: $message}'
  exit 1
}

PODS=$(kubectl get pods -n "$NAMESPACE" -o json |
  jq -r '.items[] | select(.metadata.deletionTimestamp == null) | .metadata.name')
[ -n "$PODS" ] || fail "no pods found in $NAMESPACE"

ROOT=0
NOT_ROOT=0
for POD in $PODS; do
  PID_NS=$(kubectl exec -n "$NAMESPACE" "$POD" -c falco -- readlink /proc/self/ns/pid) ||
    fail "cannot read the PID namespace of $POD"
  DONE=false
  VALUE=""
  for _ in $(seq 1 "$MAX_RETRIES"); do
    METRICS=$(kubectl get --raw "/api/v1/namespaces/$NAMESPACE/pods/$POD:8765/proxy/metrics" 2>/dev/null) || METRICS=""
    # The driver's own counters tell a Falco without iterators from one that is still starting.
    if grep -q '^falcosecurity_scap_n_evts_total' <<<"$METRICS"; then
      VALUE=$(awk -v name="$COUNTER" '$1 ~ "^" name {print $2; exit}' <<<"$METRICS")
      if [ "$PID_NS" != "$ROOT_PID_NS" ]; then
        [ -z "$VALUE" ] || fail "$POD runs in $PID_NS but uses BPF iterators"
        DONE=true
        break
      elif [ -n "$VALUE" ] && [ "$VALUE" != 0 ]; then
        DONE=true
        break
      fi
    fi
    sleep "$RETRY_DELAY"
  done
  [ "$DONE" = true ] || fail "$POD runs in $PID_NS and $COUNTER is '${VALUE:-absent}'"
  if [ "$PID_NS" = "$ROOT_PID_NS" ]; then ROOT=$((ROOT + 1)); else NOT_ROOT=$((NOT_ROOT + 1)); fi
done

jq -n --argjson root "$ROOT" --argjson not_root "$NOT_ROOT" \
  '{status: "success", pods_with_iterators: $root, pods_outside_root_pid_namespace: $not_root}'
