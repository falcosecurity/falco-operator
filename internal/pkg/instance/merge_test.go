// Copyright (C) 2026 The Falco Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package instance

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/falcosecurity/falco-operator/internal/pkg/builders"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
)

func TestEnforceStrategyConstraints(t *testing.T) {
	tests := []struct {
		name                    string
		obj                     *unstructured.Unstructured
		wantRollingUpdateAbsent bool
		strategyPath            []string
	}{
		{
			name: "Deployment Recreate removes rollingUpdate",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDeployment,
				"spec": map[string]any{
					"strategy": map[string]any{
						"type": "Recreate",
					},
				},
			}},
			wantRollingUpdateAbsent: true,
			strategyPath:            []string{"spec", "strategy"},
		},
		{
			name: "Deployment Recreate removes existing rollingUpdate",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDeployment,
				"spec": map[string]any{
					"strategy": map[string]any{
						"type": "Recreate",
						"rollingUpdate": map[string]any{
							"maxSurge":       "25%",
							"maxUnavailable": "25%",
						},
					},
				},
			}},
			wantRollingUpdateAbsent: true,
			strategyPath:            []string{"spec", "strategy"},
		},
		{
			name: "Deployment RollingUpdate does not touch rollingUpdate",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDeployment,
				"spec": map[string]any{
					"strategy": map[string]any{
						"type": "RollingUpdate",
						"rollingUpdate": map[string]any{
							"maxSurge": "50%",
						},
					},
				},
			}},
			wantRollingUpdateAbsent: false,
			strategyPath:            []string{"spec", "strategy"},
		},
		{
			name: "Deployment without strategy is a no-op",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDeployment,
				"spec": map[string]any{},
			}},
			wantRollingUpdateAbsent: false,
			strategyPath:            []string{"spec", "strategy"},
		},
		{
			name: "DaemonSet OnDelete sets rollingUpdate to null",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDaemonSet,
				"spec": map[string]any{
					"updateStrategy": map[string]any{
						"type": "OnDelete",
					},
				},
			}},
			wantRollingUpdateAbsent: true,
			strategyPath:            []string{"spec", "updateStrategy"},
		},
		{
			name: "DaemonSet OnDelete removes existing rollingUpdate",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDaemonSet,
				"spec": map[string]any{
					"updateStrategy": map[string]any{
						"type": "OnDelete",
						"rollingUpdate": map[string]any{
							"maxUnavailable": 1,
						},
					},
				},
			}},
			wantRollingUpdateAbsent: true,
			strategyPath:            []string{"spec", "updateStrategy"},
		},
		{
			name: "DaemonSet RollingUpdate does not touch rollingUpdate",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": resources.ResourceTypeDaemonSet,
				"spec": map[string]any{
					"updateStrategy": map[string]any{
						"type": "RollingUpdate",
					},
				},
			}},
			wantRollingUpdateAbsent: false,
			strategyPath:            []string{"spec", "updateStrategy"},
		},
		{
			name: "unknown kind is a no-op",
			obj: &unstructured.Unstructured{Object: map[string]any{
				"kind": "StatefulSet",
				"spec": map[string]any{
					"updateStrategy": map[string]any{
						"type": "OnDelete",
					},
				},
			}},
			wantRollingUpdateAbsent: false,
			strategyPath:            []string{"spec", "updateStrategy"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := enforceStrategyConstraints(tt.obj)
			require.NoError(t, err)

			path := make([]string, len(tt.strategyPath)+1)
			copy(path, tt.strategyPath)
			path[len(path)-1] = "rollingUpdate"
			_, found, _ := unstructured.NestedFieldNoCopy(tt.obj.Object, path...)
			if tt.wantRollingUpdateAbsent {
				assert.False(t, found, "rollingUpdate must be absent so SSA drops ownership and removes it from the live object")
			}
		})
	}
}

func TestMergeApplyConfigurationPreservesListSemantics(t *testing.T) {
	volumes := []corev1.Volume{
		{Name: "config", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
		{Name: "other", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}
	app := &corev1.Container{Name: "app", Image: "base:v1", Args: []string{"--old", "--also-old"},
		Env: []corev1.EnvVar{{Name: "OVERRIDE", Value: "old"}, {Name: "KEEP", Value: "base"}}}
	sidecar := &corev1.Container{Name: "sidecar", Image: "sidecar:v1"}
	bases := map[string]runtime.Object{
		resources.ResourceTypeDeployment: builders.NewDeployment().WithName("test").WithVolumes(volumes).
			AddContainer(app).AddContainer(sidecar).Build(),
		resources.ResourceTypeDaemonSet: builders.NewDaemonSet().WithName("test").WithVolumes(volumes).
			AddContainer(app).AddContainer(sidecar).Build(),
	}
	size := resource.MustParse("128Mi")
	overrideSpec := corev1.PodSpec{
		Volumes: []corev1.Volume{{Name: "config", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &size}}}},
		Containers: []corev1.Container{{Name: "app", Image: "user:v2", Args: []string{"--new"},
			Env: []corev1.EnvVar{{Name: "OVERRIDE", Value: "new"}, {Name: "ADD", Value: "user"}}}},
	}
	for kind, originalBase := range bases {
		for _, hasTypeMeta := range []bool{true, false} {
			name := kind + "/with-type-meta"
			if !hasTypeMeta {
				name = kind + "/without-type-meta"
			}
			t.Run(name, func(t *testing.T) {
				base := originalBase.DeepCopyObject()
				if !hasTypeMeta {
					base.GetObjectKind().SetGroupVersionKind(schema.GroupVersionKind{})
				}
				spec, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&overrideSpec)
				require.NoError(t, err)
				user := &unstructured.Unstructured{Object: map[string]any{
					"spec": map[string]any{"template": map[string]any{"spec": spec}},
				}}
				beforeBase, beforeUser := base.DeepCopyObject(), user.DeepCopy()
				merged, err := MergeApplyConfiguration(kind, base, user)
				require.NoError(t, err)
				resultSpec, found, err := unstructured.NestedMap(merged.Object, "spec", "template", "spec")
				require.NoError(t, err)
				require.True(t, found)
				var result corev1.PodSpec
				require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(resultSpec, &result))
				expectedVolumes := []corev1.Volume{*volumes[0].DeepCopy(), *volumes[1].DeepCopy()}
				expectedVolumes[0].EmptyDir.SizeLimit = &size
				require.ElementsMatch(t, expectedVolumes, result.Volumes)
				expectedApp := app.DeepCopy()
				expectedApp.Image = "user:v2"
				expectedApp.Args = []string{"--new"}
				expectedApp.Env = []corev1.EnvVar{{Name: "OVERRIDE", Value: "new"}, {Name: "KEEP", Value: "base"}, {Name: "ADD", Value: "user"}}
				require.ElementsMatch(t, []corev1.Container{*expectedApp, *sidecar}, result.Containers)
				require.Equal(t, kind, merged.GetKind())
				require.Equal(t, "apps/v1", merged.GetAPIVersion())
				require.Equal(t, beforeBase, base)
				require.Equal(t, beforeUser, user)
			})
		}
	}
}

func TestMergeApplyConfigurationEnvOverrides(t *testing.T) {
	values := map[string]corev1.EnvVar{
		"literal": {Name: "SETTING", Value: "default"},
		"empty":   {Name: "SETTING"},
		"configmap": {Name: "SETTING", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}, Key: "key", Optional: new(true),
		}}},
		"secret": {Name: "SETTING", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}, Key: "key",
		}}},
		"field": {Name: "SETTING", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{
			APIVersion: "v1", FieldPath: "metadata.name",
		}}},
		"resource": {Name: "SETTING", ValueFrom: &corev1.EnvVarSource{ResourceFieldRef: &corev1.ResourceFieldSelector{
			ContainerName: "app", Resource: "limits.cpu",
		}}},
		"file": {Name: "SETTING", ValueFrom: &corev1.EnvVarSource{FileKeyRef: &corev1.FileKeySelector{
			VolumeName: "settings", Path: "env", Key: "key",
		}}},
	}
	overrides := make(map[string][]corev1.EnvVar, len(values)+6)
	for name, value := range values {
		overrides[name] = []corev1.EnvVar{value}
	}
	overrides["literal"] = []corev1.EnvVar{{Name: "SETTING", Value: "custom"}}
	overrides["configmap"] = []corev1.EnvVar{{Name: "SETTING", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "other"}, Key: "other",
	}}}}
	overrides["omitted"] = nil
	overrides["empty list"] = []corev1.EnvVar{}
	overrides["new variable"] = []corev1.EnvVar{{Name: "ADDED", Value: "new"}}
	overrides["invalid value and source"] = []corev1.EnvVar{{Name: "SETTING", Value: "invalid", ValueFrom: values["secret"].ValueFrom}}
	overrides["invalid two sources"] = []corev1.EnvVar{{Name: "SETTING", ValueFrom: &corev1.EnvVarSource{
		SecretKeyRef: values["secret"].ValueFrom.SecretKeyRef, ConfigMapKeyRef: values["configmap"].ValueFrom.ConfigMapKeyRef,
	}}}
	overrides["invalid empty source"] = []corev1.EnvVar{{Name: "SETTING", ValueFrom: &corev1.EnvVarSource{}}}

	for _, kind := range []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet} {
		for _, field := range []string{"containers", "initContainers"} {
			for baseName, baseValue := range values {
				for name, env := range overrides {
					t.Run(kind+"/"+field+"/"+baseName+" to "+name, func(t *testing.T) {
						baseEnv := []corev1.EnvVar{baseValue, {Name: "KEEP", Value: "$(SETTING)"}}
						defs := &resources.InstanceDefaults{ContainerName: "app", SupportsDaemonSet: true}
						template := &corev1.PodTemplateSpec{}
						if field == "containers" {
							defs.EnvVars = baseEnv
							template.Spec.Containers = []corev1.Container{{Name: "app", Env: env}}
						} else {
							defs.InitContainers = []resources.ContainerDefaults{{Container: corev1.Container{Name: "prepare", Env: baseEnv}}}
							template.Spec.InitContainers = []corev1.Container{{Name: "prepare", Env: env}}
						}
						beforeTemplate := template.DeepCopy()
						base, err := resources.GenerateWorkload(kind, &metav1.ObjectMeta{Name: "test"}, defs)
						require.NoError(t, err)
						user, err := resources.GenerateUserOverlay(kind, "test", defs, resources.WithOverlayPodTemplateSpec(template))
						require.NoError(t, err)
						beforeBase, beforeUser := base.DeepCopyObject(), user.DeepCopy()
						merged, err := MergeApplyConfiguration(kind, base, user)
						require.NoError(t, err)
						containers, found, err := unstructured.NestedSlice(merged.Object, "spec", "template", "spec", field)
						require.NoError(t, err)
						require.True(t, found)
						var got corev1.Container
						require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(containers[0].(map[string]any), &got))
						want := append([]corev1.EnvVar(nil), baseEnv...)
						if len(env) != 0 {
							if env[0].Name == "SETTING" {
								want[0] = env[0]
							} else {
								want = append(want, env[0])
							}
						}
						wantJSON, err := json.Marshal(want)
						require.NoError(t, err)
						gotJSON, err := json.Marshal(got.Env)
						require.NoError(t, err)
						assert.JSONEq(t, string(wantJSON), string(gotJSON), "replace only explicit entries, preserving order and invalid input")
						// Mutate the returned object itself, not the decoded copy.
						rawContainers, _, err := unstructured.NestedFieldNoCopy(merged.Object, "spec", "template", "spec", field)
						require.NoError(t, err)
						rawEnv := rawContainers.([]any)[0].(map[string]any)["env"].([]any)
						for _, entry := range rawEnv {
							value := entry.(map[string]any)
							value["value"] = "changed after merge"
							if source, ok := value["valueFrom"].(map[string]any); ok {
								clear(source)
							}
						}
						assert.Equal(t, beforeBase, base)
						assert.Equal(t, beforeUser, user)
						assert.Equal(t, beforeTemplate, template)
					})
				}
			}
		}
	}
}

// mergePodSpec merges template over the defaults in defs, checks that no input changes and returns the pod spec.
func mergePodSpec(t *testing.T, kind string, defs *resources.InstanceDefaults, template *corev1.PodTemplateSpec) *corev1.PodSpec {
	t.Helper()
	base, err := resources.GenerateWorkload(kind, &metav1.ObjectMeta{Name: "test"}, defs)
	require.NoError(t, err)
	user, err := resources.GenerateUserOverlay(kind, "test", defs, resources.WithOverlayPodTemplateSpec(template))
	require.NoError(t, err)
	beforeBase, beforeUser := base.DeepCopyObject(), user.DeepCopy()
	merged, err := MergeApplyConfiguration(kind, base, user)
	require.NoError(t, err)
	assert.Equal(t, beforeBase, base)
	assert.Equal(t, beforeUser, user)
	spec, found, err := unstructured.NestedMap(merged.Object, "spec", "template", "spec")
	require.NoError(t, err)
	require.True(t, found)
	podSpec := &corev1.PodSpec{}
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(spec, podSpec))
	return podSpec
}

func TestMergeApplyConfigurationVolumeOverrides(t *testing.T) {
	hostPath := &corev1.HostPathVolumeSource{Path: "/var/run"}
	hostDirectory := &corev1.HostPathVolumeSource{Path: "/run", Type: new(corev1.HostPathDirectory)}
	emptyDir := &corev1.EmptyDirVolumeSource{}
	configMap := &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "settings"}}
	tests := map[string]struct {
		base, override, want corev1.VolumeSource
	}{
		"hostPath to emptyDir": {
			base:     corev1.VolumeSource{HostPath: hostPath},
			override: corev1.VolumeSource{EmptyDir: emptyDir},
			want:     corev1.VolumeSource{EmptyDir: emptyDir},
		},
		"emptyDir to configMap": {
			base:     corev1.VolumeSource{EmptyDir: emptyDir},
			override: corev1.VolumeSource{ConfigMap: configMap},
			want:     corev1.VolumeSource{ConfigMap: configMap},
		},
		"same source is merged": {
			base:     corev1.VolumeSource{HostPath: hostPath},
			override: corev1.VolumeSource{HostPath: hostDirectory},
			want:     corev1.VolumeSource{HostPath: hostDirectory},
		},
		"no source keeps the default": {
			base: corev1.VolumeSource{HostPath: hostPath},
			want: corev1.VolumeSource{HostPath: hostPath},
		},
		"invalid two sources": {
			base:     corev1.VolumeSource{HostPath: hostPath},
			override: corev1.VolumeSource{EmptyDir: emptyDir, ConfigMap: configMap},
			want:     corev1.VolumeSource{EmptyDir: emptyDir, ConfigMap: configMap},
		},
	}
	for _, kind := range []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet} {
		for name, tt := range tests {
			t.Run(kind+"/"+name, func(t *testing.T) {
				volumes := func(source corev1.VolumeSource) []corev1.Volume {
					return []corev1.Volume{{Name: "data", VolumeSource: source}}
				}
				keep := corev1.Volume{Name: "keep", VolumeSource: corev1.VolumeSource{HostPath: hostPath}}
				defs := &resources.InstanceDefaults{
					ContainerName: "app", SupportsDaemonSet: true, Volumes: append(volumes(tt.base), keep),
				}
				got := mergePodSpec(t, kind, defs, &corev1.PodTemplateSpec{Spec: corev1.PodSpec{Volumes: volumes(tt.override)}})
				assert.Equal(t, append(volumes(tt.want), keep), got.Volumes)
			})
		}
	}
}

func TestMergeApplyConfigurationProbeOverrides(t *testing.T) {
	httpGet := &corev1.HTTPGetAction{Path: "/healthz", Port: intstr.FromInt32(8765)}
	otherPort := &corev1.HTTPGetAction{Path: httpGet.Path, Port: intstr.FromInt32(9000)}
	tcpSocket := &corev1.TCPSocketAction{Port: intstr.FromInt32(8765)}
	exec := &corev1.ExecAction{Command: []string{"true"}}
	grpc := &corev1.GRPCAction{Port: 8765, Service: new("health")}
	base := corev1.Probe{PeriodSeconds: 15, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{HTTPGet: httpGet}}
	tests := map[string]struct {
		override, want corev1.Probe
	}{
		"tcpSocket": {
			override: corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: tcpSocket}},
			want:     corev1.Probe{PeriodSeconds: 15, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{TCPSocket: tcpSocket}},
		},
		"exec with timing": {
			override: corev1.Probe{PeriodSeconds: 30, ProbeHandler: corev1.ProbeHandler{Exec: exec}},
			want:     corev1.Probe{PeriodSeconds: 30, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{Exec: exec}},
		},
		"grpc": {
			override: corev1.Probe{ProbeHandler: corev1.ProbeHandler{GRPC: grpc}},
			want:     corev1.Probe{PeriodSeconds: 15, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{GRPC: grpc}},
		},
		"same handler is merged": {
			override: corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Port: otherPort.Port}}},
			want:     corev1.Probe{PeriodSeconds: 15, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{HTTPGet: otherPort}},
		},
		"timing only keeps the default handler": {
			override: corev1.Probe{PeriodSeconds: 30},
			want:     corev1.Probe{PeriodSeconds: 30, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{HTTPGet: httpGet}},
		},
		"invalid two handlers": {
			override: corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: exec, TCPSocket: tcpSocket}},
			want:     corev1.Probe{PeriodSeconds: 15, FailureThreshold: 3, ProbeHandler: corev1.ProbeHandler{Exec: exec, TCPSocket: tcpSocket}},
		},
	}
	probes := map[string]func(*corev1.Container) **corev1.Probe{
		"startup":   func(c *corev1.Container) **corev1.Probe { return &c.StartupProbe },
		"liveness":  func(c *corev1.Container) **corev1.Probe { return &c.LivenessProbe },
		"readiness": func(c *corev1.Container) **corev1.Probe { return &c.ReadinessProbe },
	}
	for _, kind := range []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet} {
		for name, tt := range tests {
			t.Run(kind+"/"+name, func(t *testing.T) {
				defs := &resources.InstanceDefaults{
					ContainerName: "app", SupportsDaemonSet: true,
					StartupProbe: &base, LivenessProbe: &base, ReadinessProbe: &base,
					InitContainers: []resources.ContainerDefaults{{Container: corev1.Container{
						Name: "prepare", StartupProbe: &base, LivenessProbe: &base, ReadinessProbe: &base,
					}}},
				}
				for probe, field := range probes {
					app, prepare := corev1.Container{Name: "app"}, corev1.Container{Name: "prepare"}
					*field(&app), *field(&prepare) = &tt.override, &tt.override
					got := mergePodSpec(t, kind, defs, &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
						Containers: []corev1.Container{app}, InitContainers: []corev1.Container{prepare},
					}})
					for other, field := range probes {
						want := &base
						if other == probe {
							want = &tt.want
						}
						assert.Equal(t, want, *field(&got.Containers[0]), "%s probe of the container, overriding %s", other, probe)
						assert.Equal(t, want, *field(&got.InitContainers[0]), "%s probe of the init container, overriding %s", other, probe)
					}
				}
			})
		}
	}
}

func TestMergeApplyConfigurationSubPathOverrides(t *testing.T) {
	defaultMount := corev1.VolumeMount{Name: "config", MountPath: "/etc/falco/falco.yaml", SubPath: "falco.yaml"}
	withSubPaths := func(subPath, subPathExpr string) corev1.VolumeMount {
		return corev1.VolumeMount{Name: defaultMount.Name, MountPath: defaultMount.MountPath, SubPath: subPath, SubPathExpr: subPathExpr}
	}
	custom, expanded := withSubPaths("custom.yaml", ""), withSubPaths("", "$(NODE_NAME).yaml")
	tests := map[string]struct {
		override, want corev1.VolumeMount
	}{
		"subPathExpr":                  {override: expanded, want: expanded},
		"subPath":                      {override: custom, want: custom},
		"no subpath keeps the default": {override: withSubPaths("", ""), want: defaultMount},
	}
	for _, kind := range []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet} {
		for name, tt := range tests {
			t.Run(kind+"/"+name, func(t *testing.T) {
				defs := &resources.InstanceDefaults{
					ContainerName: "app", SupportsDaemonSet: true, VolumeMounts: []corev1.VolumeMount{defaultMount},
				}
				got := mergePodSpec(t, kind, defs, &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", VolumeMounts: []corev1.VolumeMount{tt.override}}},
				}})
				assert.Equal(t, []corev1.VolumeMount{tt.want}, got.Containers[0].VolumeMounts)
			})
		}
	}
}

func TestMergeApplyConfigurationRejectsMalformedEnv(t *testing.T) {
	for name, env := range map[string][]any{
		"missing name": {map[string]any{"value": "test"}},
		"null name":    {map[string]any{"name": nil, "value": "test"}},
		"duplicate":    {map[string]any{"name": "SAME", "value": "one"}, map[string]any{"name": "SAME", "value": "two"}},
		"null entry":   {nil},
	} {
		t.Run(name, func(t *testing.T) {
			base := builders.NewDeployment().WithName("test").AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build()
			user := &unstructured.Unstructured{Object: map[string]any{
				"spec": map[string]any{"template": map[string]any{"spec": map[string]any{
					"containers": []any{map[string]any{"name": "app", "env": env}},
				}}},
			}}
			_, err := MergeApplyConfiguration(resources.ResourceTypeDeployment, base, user)
			require.Error(t, err)
		})
	}
}

func TestMergeApplyConfigurationEnforcesStrategyConstraints(t *testing.T) {
	tests := []struct {
		kind, strategyField, strategyType string
	}{
		{resources.ResourceTypeDeployment, "strategy", "Recreate"},
		{resources.ResourceTypeDaemonSet, "updateStrategy", "OnDelete"},
	}
	for _, tt := range tests {
		t.Run(tt.kind, func(t *testing.T) {
			base := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "apps/v1", "kind": tt.kind,
				"spec": map[string]any{tt.strategyField: map[string]any{
					"type": "RollingUpdate", "rollingUpdate": map[string]any{"maxUnavailable": "25%"},
				}},
			}}
			overrides := &unstructured.Unstructured{Object: map[string]any{
				"spec": map[string]any{tt.strategyField: map[string]any{"type": tt.strategyType}},
			}}
			beforeBase, beforeOverrides := base.DeepCopy(), overrides.DeepCopy()
			merged, err := MergeApplyConfiguration(tt.kind, base, overrides)
			require.NoError(t, err)
			strategy, found, err := unstructured.NestedMap(merged.Object, "spec", tt.strategyField)
			require.NoError(t, err)
			require.True(t, found)
			require.Equal(t, map[string]any{"type": tt.strategyType}, strategy)
			require.Equal(t, beforeBase, base)
			require.Equal(t, beforeOverrides, overrides)
		})
	}
}

func TestMergeApplyConfiguration(t *testing.T) {
	tests := []struct {
		name               string
		kind               string
		base               runtime.Object
		user               *unstructured.Unstructured
		wantErr            bool
		wantKind           string
		wantAPIVersion     string
		wantContainerImage string
	}{
		{
			name: "merges Deployment with user overrides",
			kind: resources.ResourceTypeDeployment,
			base: builders.NewDeployment().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
					"spec": map[string]any{
						"template": map[string]any{
							"spec": map[string]any{
								"containers": []any{
									map[string]any{"name": "app", "image": "user:v2"},
								},
							},
						},
					},
				},
			},
			wantKind:           resources.ResourceTypeDeployment,
			wantAPIVersion:     "apps/v1",
			wantContainerImage: "user:v2",
		},
		{
			name: "merges DaemonSet with user overrides",
			kind: resources.ResourceTypeDaemonSet,
			base: builders.NewDaemonSet().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
					"spec":     map[string]any{},
				},
			},
			wantKind:       resources.ResourceTypeDaemonSet,
			wantAPIVersion: "apps/v1",
		},
		{
			name: "merges DaemonSet with empty user spec preserves base containers",
			kind: resources.ResourceTypeDaemonSet,
			base: builders.NewDaemonSet().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
				},
			},
			wantKind:           resources.ResourceTypeDaemonSet,
			wantAPIVersion:     "apps/v1",
			wantContainerImage: "base:v1",
		},
		{
			name: "returns error for empty kind",
			kind: "",
			base: builders.NewDeployment().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
				},
			},
			wantErr: true,
		},
		{
			name: "returns error for unknown kind",
			kind: "NonExistent",
			base: builders.NewDeployment().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
				},
			},
			wantErr: true,
		},
		{
			name: "returns error when user overrides contain invalid type for field",
			kind: resources.ResourceTypeDeployment,
			base: builders.NewDeployment().WithName("test").WithNamespace("default").
				WithSelector(map[string]string{"app": "test"}).
				AddContainer(&corev1.Container{Name: "app", Image: "base:v1"}).Build(),
			user: &unstructured.Unstructured{
				Object: map[string]any{
					"metadata": map[string]any{"name": "test", "namespace": "default"},
					"spec": map[string]any{
						// replicas expects an integer, not a string — causes schema validation error.
						"replicas": "not-a-number",
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := MergeApplyConfiguration(tt.kind, tt.base, tt.user)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result)

			assert.Equal(t, tt.wantKind, result.GetKind())
			assert.Equal(t, tt.wantAPIVersion, result.GetAPIVersion())

			if tt.wantContainerImage != "" {
				containers, found, err := unstructured.NestedSlice(
					result.Object, "spec", "template", "spec", "containers",
				)
				require.NoError(t, err)
				require.True(t, found)
				require.NotEmpty(t, containers)
				c0, ok := containers[0].(map[string]any)
				require.True(t, ok, "expected container to be map[string]interface{}")
				assert.Equal(t, tt.wantContainerImage, c0["image"])
			}
		})
	}
}
