# Falco CRD Reference

**API Version**: `instance.falcosecurity.dev/v1alpha1`
**Kind**: `Falco`
**Short Name**: `falco`
**Category**: `falcosecurity`

## Description

The `Falco` Custom Resource defines a Falco instance in the cluster. The operator reconciles each Falco CR into either a DaemonSet or a Deployment, complete with RBAC, a Service, a base ConfigMap, the Artifact Operator sidecar, and a DriverLoader init container.

## Spec

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `type` | `*string` | `DaemonSet` | Deployment mode: `DaemonSet` or `Deployment` |
| `replicas` | `*int32` | `1` | Number of replicas (Deployment mode only) |
| `version` | `*string` | *(built-in default)* | Falco version to deploy. A version-number or `latest` tag on the Falco container image in `podTemplateSpec` takes precedence. If that image has another kind of tag or is pinned by digest, this field declares the Falco version it holds. If omitted, the operator uses the built-in default pinned in this operator release. |
| `driver.kind` | `string` | *(unset)* | Driver Falco uses: `modern_ebpf`, `kmod` or `nodriver`. Sets `engine.kind` and limits host mounts and privileges to what the driver needs. When unset, a Deployment uses `nodriver`, and a DaemonSet uses `modern_ebpf` with every default host mount. See [Driver Kind](../configuration.md#driver-kind). |
| `podTemplateSpec` | `*corev1.PodTemplateSpec` | *(operator defaults)* | Custom pod template to override defaults |
| `updateStrategy` | `*appsv1.DaemonSetUpdateStrategy` | — | Update strategy for DaemonSet mode |
| `strategy` | `*appsv1.DeploymentStrategy` | — | Update strategy for Deployment mode |

## Status

| Field | Type | Description |
|-------|------|-------------|
| `conditions` | `[]metav1.Condition` | `Reconciled` and `Available` conditions |
| `resourceType` | `string` | Resolved deployment type (`DaemonSet` or `Deployment`) |
| `version` | `string` | Resolved Falco version of the workload last applied. A change that is refused does not update it |

## PrintColumns

`kubectl get falco` displays:

| Column | Source |
|--------|--------|
| Type | `.status.resourceType` |
| Version | `.status.version` |
| Reconciled | `.status.conditions[?(@.type=="Reconciled")].status` |
| Available | `.status.conditions[?(@.type=="Available")].status` |
| Age | `.metadata.creationTimestamp` |

## Examples

### Minimal (all defaults)

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata:
  name: falco
spec: {}
```

Deploys Falco as a DaemonSet with `modern_ebpf` engine on every node.

### DaemonSet with rolling update

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata:
  name: falco
spec:
  type: DaemonSet
  updateStrategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 1
```

### Deployment mode

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata:
  name: falco-plugins
  namespace: falco-plugins
spec:
  type: Deployment
  replicas: 2
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxUnavailable: 1
      maxSurge: 1
```

### DaemonSet with only the host mounts of its driver

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata:
  name: falco
spec:
  driver:
    kind: modern_ebpf
```

### Custom pod template

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata:
  name: falco-custom
spec:
  podTemplateSpec:
    spec:
      containers:
        - name: falco
          image: falcosecurity/falco:0.45.2
          resources:
            requests:
              cpu: 200m
              memory: 1Gi
            limits:
              cpu: 2000m
              memory: 2Gi
```

## Notes

- When `type` is omitted, the operator defaults to `DaemonSet` mode.
- The operator resolves the Falco version from the Falco container image tag in `podTemplateSpec` when that tag is a version number or `latest`, otherwise from `version`, otherwise, when neither is set, it uses the built-in default pinned in this operator release. Set `version` for an image tagged with something else or pinned by digest: version-dependent behaviour, such as how Falco is reloaded, follows it. A tag that reads as a version number, as a date such as `20260101` or `v20260115` does, is taken for one. Without a declaration the version is unknown, `status.version` shows the tag or the digest, and Falco is reloaded the way every version supports. With `hostPID: true` such an instance is refused instead, and `status.version` does not change.
- The `podTemplateSpec` allows full customization of the Falco pod, including the Artifact Operator sidecar (`containers` entry named `artifact-operator`) and the Falco container (named `falco`).
- `hostPID: true` in `podTemplateSpec` needs Falco 0.45.0 or later. See [Host PID namespace and BPF iterators](../configuration.md#host-pid-namespace-and-bpf-iterators).
- Only one Falco CR should be created per namespace to avoid conflicts.
