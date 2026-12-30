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

package falco

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/image"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
	operatorversion "github.com/falcosecurity/falco-operator/internal/pkg/version"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

var falcoDefs = resources.FalcoDefaults

func TestGenerateApplyConfigurationDownloadTimeout(t *testing.T) {
	original := resources.FalcoDefaults.SidecarContainers[0].DeepCopy()
	t.Cleanup(func() { resources.FalcoDefaults.SidecarContainers[0].Container = *original })
	resources.SetArtifactDownloadTimeout(2 * time.Minute)
	defaults := resources.FalcoDefaults.SidecarContainers[0].DeepCopy()
	for _, kind := range []string{resources.ResourceTypeDaemonSet, resources.ResourceTypeDeployment} {
		for _, secure := range []bool{false, true} {
			for name, override := range map[string]*corev1.EnvVar{
				"default": nil,
				"literal": {Name: "ARTIFACT_DOWNLOAD_TIMEOUT", Value: "30s"},
				"configmap": {Name: "ARTIFACT_DOWNLOAD_TIMEOUT", ValueFrom: &corev1.EnvVarSource{
					ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "download-settings"}, Key: "timeout",
					},
				}},
			} {
				t.Run(fmt.Sprintf("%s/TLS=%t/%s", kind, secure, name), func(t *testing.T) {
					falco := newTestFalcoName()
					falco.Spec.Type = &kind
					want := corev1.EnvVar{Name: "ARTIFACT_DOWNLOAD_TIMEOUT", Value: "2m0s"}
					if override != nil {
						want = *override
						falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: falcoDefs.SidecarContainerName,
								Env: []corev1.EnvVar{want}}},
						}}
					}
					before := falco.DeepCopy()
					certName, caName := "", ""
					if secure {
						certName, caName = "client-tls", "artifact-ca"
					}
					result, err := generateApplyConfiguration(falco, kind, defaultsFor(falco, kind), certName, caName)
					require.NoError(t, err)
					var sidecar corev1.Container
					require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(
						mustFindContainer(t, mustGetContainers(t, result), falcoDefs.SidecarContainerName), &sidecar))
					count := 0
					for _, env := range sidecar.Env {
						if env.Name == "ARTIFACT_DOWNLOAD_TIMEOUT" {
							count++
							assert.Equal(t, want, env)
						}
					}
					assert.Equal(t, 1, count)
					for _, env := range original.Env {
						assert.Contains(t, sidecar.Env, env)
					}
					assert.Equal(t, defaults.ReadinessProbe, sidecar.ReadinessProbe)
					assert.Equal(t, defaults.LivenessProbe, sidecar.LivenessProbe)
					for _, mount := range defaults.VolumeMounts {
						assert.Contains(t, sidecar.VolumeMounts, mount)
					}
					assert.Equal(t, before, falco)
					assert.Equal(t, defaults, &resources.FalcoDefaults.SidecarContainers[0].Container)
				})
			}
		}
	}
}

// buildFalcoImageStringFromVersion builds the expected Falco image string for a given
// version, defaulting to FalcoTag when version is empty, for comparison against
// controller output in tests.
func buildFalcoImageStringFromVersion(version string) string {
	if version == "" {
		version = image.FalcoTag
	}
	return fmt.Sprintf("%s/%s/%s:%s", image.Registry, image.Namespace, image.Falco, version)
}

// mustGetContainers extracts the containers list from an unstructured workload.
func mustGetContainers(t *testing.T, obj *unstructured.Unstructured) []any {
	t.Helper()
	containers, found, err := unstructured.NestedSlice(obj.Object, "spec", "template", "spec", "containers")
	require.NoError(t, err)
	require.True(t, found, "containers not found")
	return containers
}

// mustFindContainer finds a container by name in the containers list.
func mustFindContainer(t *testing.T, containers []any, name string) map[string]any {
	t.Helper()
	for _, c := range containers {
		cm := c.(map[string]any)
		if cm["name"] == name {
			return cm
		}
	}
	t.Fatalf("container %q not found", name)
	return nil
}

// newTestFalcoName returns a bare Falco fixture named "test-f" in testutil.TestNamespace.
func newTestFalcoName() *instancev1alpha1.Falco {
	return &instancev1alpha1.Falco{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-f",
			Namespace: testutil.TestNamespace,
		},
	}
}

func TestGenerateApplyConfiguration(t *testing.T) {
	tests := []struct {
		name                string
		falco               *instancev1alpha1.Falco
		wantKind            string
		wantContainerCount  int
		wantMainImage       string
		wantTolerationCount int
		wantPodLabels       map[string]string
		wantReplicas        int64
		wantStrategyType    string
		wantUpdateStrategy  string
		wantErr             string
	}{
		{
			name:                "default DaemonSet produces expected base with sidecar as regular container",
			falco:               newTestFalcoName(),
			wantKind:            resources.ResourceTypeDaemonSet,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantUpdateStrategy: string(appsv1.RollingUpdateDaemonSetStrategyType),
		},
		{
			name: "Deployment type produces Deployment kind",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				return f
			}(),
			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "custom version overrides container image",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.38.0")
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion("0.38.0"),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "custom replicas are propagated in Deployment",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Replicas = new(int32(3))
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     3,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "Recreate strategy overrides default RollingUpdate",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Strategy = &appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RecreateDeploymentStrategyType),
		},
		{
			name: "OnDelete updateStrategy overrides default RollingUpdate for DaemonSet",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.UpdateStrategy = &appsv1.DaemonSetUpdateStrategy{Type: appsv1.OnDeleteDaemonSetStrategyType}
				return f
			}(),

			wantKind:            resources.ResourceTypeDaemonSet,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantUpdateStrategy: string(appsv1.OnDeleteDaemonSetStrategyType),
		},
		{
			name: "CR labels propagate to pod template",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Labels = map[string]string{"team": "security", "env": "prod"}
				return f
			}(),

			wantKind:            resources.ResourceTypeDaemonSet,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion(""),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
				"team":                       "security",
				"env":                        "prod",
			},
			wantUpdateStrategy: string(appsv1.RollingUpdateDaemonSetStrategyType),
		},
		{
			name: "custom PodTemplateSpec merges with base preserving probes and volumes",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: testContainerName, Image: "custom-repo/falco:custom"}},
					},
				}
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       "custom-repo/falco:custom",
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "version is ignored when PodTemplateSpec provides main container",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.38.0")
				f.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: testContainerName, Image: "custom-repo/falco:custom"}},
					},
				}
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       "custom-repo/falco:custom",
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "version applies when PodTemplateSpec has only pod-level fields",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.38.0")
				f.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						NodeSelector: map[string]string{"disktype": "ssd"},
					},
				}
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  2,
			wantMainImage:       buildFalcoImageStringFromVersion("0.38.0"),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "version applies when PodTemplateSpec has only a sidecar container",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.38.0")
				f.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "my-sidecar", Image: "sidecar:latest"}},
					},
				}
				return f
			}(),

			wantKind:            resources.ResourceTypeDeployment,
			wantContainerCount:  3,
			wantMainImage:       buildFalcoImageStringFromVersion("0.38.0"),
			wantTolerationCount: len(falcoDefs.Tolerations),
			wantPodLabels: map[string]string{
				"app.kubernetes.io/name":     "test-f",
				"app.kubernetes.io/instance": "test-f",
			},
			wantReplicas:     1,
			wantStrategyType: string(appsv1.RollingUpdateDeploymentStrategyType),
		},
		{
			name: "invalid type returns error",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoName()
				f.Spec.Type = new("InvalidType")
				return f
			}(),
			wantErr: "unsupported resource type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			falco := tt.falco
			result, err := generateApplyConfiguration(falco, tt.wantKind, defaultsFor(falco, tt.wantKind), "", "")

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, result)
			defs := defaultsFor(falco, tt.wantKind).effective

			// Kind and identity.
			assert.Equal(t, tt.wantKind, result.GetKind())
			assert.Equal(t, "apps/v1", result.GetAPIVersion())
			assert.Equal(t, falco.Name, result.GetName())
			assert.Equal(t, testutil.TestNamespace, result.GetNamespace())

			// Pod template labels.
			podLabels, _, _ := unstructured.NestedStringMap(result.Object, "spec", "template", "metadata", "labels")
			for k, v := range tt.wantPodLabels {
				assert.Equal(t, v, podLabels[k], "pod template label %s", k)
			}

			// Containers.
			containers := mustGetContainers(t, result)
			assert.Len(t, containers, tt.wantContainerCount)
			mainContainer := mustFindContainer(t, containers, falcoDefs.ContainerName)
			assert.Equal(t, tt.wantMainImage, mainContainer["image"])

			// Probes survive merge.
			assert.NotNil(t, mainContainer["livenessProbe"], "livenessProbe should survive merge")
			assert.NotNil(t, mainContainer["readinessProbe"], "readinessProbe should survive merge")

			// SecurityContext survives merge.
			privileged, _, _ := unstructured.NestedBool(mainContainer, "securityContext", "privileged")
			assert.Equal(t, tt.wantKind == resources.ResourceTypeDaemonSet, privileged)

			// Ports survive merge.
			ports, _, _ := unstructured.NestedSlice(mainContainer, "ports")
			assert.Len(t, ports, len(falcoDefs.DefaultPorts))

			// Resources survive merge.
			assert.NotNil(t, mainContainer["resources"], "resources should survive merge")

			// Env vars survive merge.
			envVars, _, _ := unstructured.NestedSlice(mainContainer, "env")
			assert.GreaterOrEqual(t, len(envVars), len(falcoDefs.EnvVars))

			// VolumeMounts survive merge.
			volumeMounts, _, _ := unstructured.NestedSlice(mainContainer, "volumeMounts")
			assert.GreaterOrEqual(t, len(volumeMounts), len(defs.VolumeMounts))

			// ServiceAccount.
			saName, _, _ := unstructured.NestedString(result.Object, "spec", "template", "spec", "serviceAccountName")
			assert.Equal(t, falco.Name, saName)

			// Tolerations.
			tolerations, _, _ := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "tolerations")
			assert.Len(t, tolerations, tt.wantTolerationCount)

			// Volumes.
			volumes, _, _ := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "volumes")
			assert.GreaterOrEqual(t, len(volumes), len(defs.Volumes))

			// Replicas (Deployment only).
			if tt.wantReplicas > 0 {
				replicas, found, _ := unstructured.NestedInt64(result.Object, "spec", "replicas")
				require.True(t, found, "replicas should be set")
				assert.Equal(t, tt.wantReplicas, replicas)
			}

			// Strategy (Deployment only).
			if tt.wantStrategyType != "" {
				strategyType, _, _ := unstructured.NestedString(result.Object, "spec", "strategy", "type")
				assert.Equal(t, tt.wantStrategyType, strategyType)
			}

			// UpdateStrategy (DaemonSet only).
			if tt.wantUpdateStrategy != "" {
				usType, _, _ := unstructured.NestedString(result.Object, "spec", "updateStrategy", "type")
				assert.Equal(t, tt.wantUpdateStrategy, usType)
			}

			// Verify sidecar container exists when expected.
			if tt.wantContainerCount > 1 {
				sidecarFound := false
				for _, c := range containers {
					cm := c.(map[string]any)
					if cm["name"] == falcoDefs.SidecarContainerName {
						sidecarFound = true
						break
					}
				}
				assert.True(t, sidecarFound, "sidecar container artifact-operator should be present")
			}

		})
	}
}

func TestGenerateApplyConfigurationImageRegistry(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const requested = "0.40.0"
	previous := image.Registry
	t.Cleanup(func() { image.Registry = previous })

	tests := []struct {
		name            string
		version         *string
		mainImage       string
		memory          bool
		env             bool
		sidecarImage    string
		extraContainers bool
		wantTag         string
	}{
		{name: "default version", wantTag: image.FalcoTag},
		{name: "empty version uses default", version: new(""), wantTag: image.FalcoTag},
		{name: "requested version", version: new(requested), wantTag: requested},
		{name: "memory override keeps requested version", version: new(requested), memory: true, wantTag: requested},
		{name: "env override keeps requested version", version: new(requested), env: true, wantTag: requested},
		{name: "memory override keeps default version", memory: true, wantTag: image.FalcoTag},
		{name: "env override keeps default version", env: true, wantTag: image.FalcoTag},
		{name: "memory override with empty version", version: new(""), memory: true, wantTag: image.FalcoTag},
		{
			name: "main image override keeps generated sidecar", version: new(requested), memory: true,
			mainImage: "docker.io/custom/falco@" + digest,
		},
		{
			name: "explicit Docker Hub images win", version: new(requested),
			mainImage: "docker.io/falcosecurity/falco:custom", sidecarImage: "docker.io/falcosecurity/artifact-operator:custom",
		},
		{
			name: "explicit external images win", version: new(requested),
			mainImage: "registry.example.net:5000/team/falco:custom", sidecarImage: "quay.io/team/artifact-operator:custom",
		},
		{
			name: "unqualified images remain literal", version: new(requested),
			mainImage: "falcosecurity/falco:custom", sidecarImage: "falcosecurity/artifact-operator:custom",
		},
		{
			name: "tagless images remain literal", version: new(requested),
			mainImage: "falco", sidecarImage: "custom/operator",
		},
		{
			name: "digest-only images remain literal", version: new(requested), memory: true,
			mainImage: "docker.io/custom/falco@" + digest, sidecarImage: "falcosecurity/artifact-operator@" + digest,
		},
		{
			name: "tag and digest images remain literal", version: new(requested),
			mainImage: "docker.io/custom/falco:custom@" + digest, sidecarImage: "falcosecurity/artifact-operator:custom@" + digest,
		},
		{name: "sidecar override keeps generated main image", sidecarImage: "quay.io/team/operator:custom", wantTag: image.FalcoTag},
		{name: "additional containers remain literal", extraContainers: true, wantTag: image.FalcoTag},
	}
	for _, registry := range []string{"docker.io", "registry.example.com:5000/team/cache"} {
		for _, kind := range []string{resources.ResourceTypeDaemonSet, resources.ResourceTypeDeployment} {
			for _, tt := range tests {
				t.Run(registry+"/"+kind+"/"+tt.name, func(t *testing.T) {
					require.NoError(t, image.SetRegistry(registry))
					falco := newTestFalcoName()
					falco.Spec.Type = &kind
					falco.Spec.Version = tt.version
					template := &corev1.PodTemplateSpec{}
					if tt.mainImage != "" || tt.memory || tt.env {
						main := corev1.Container{Name: falcoDefs.ContainerName, Image: tt.mainImage}
						if tt.memory {
							main.Resources.Requests = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")}
						}
						if tt.env {
							main.Env = []corev1.EnvVar{{Name: "CUSTOM", Value: "preserved"}}
						}
						template.Spec.Containers = append(template.Spec.Containers, main)
					}
					if tt.sidecarImage != "" {
						template.Spec.Containers = append(template.Spec.Containers,
							corev1.Container{Name: falcoDefs.SidecarContainerName, Image: tt.sidecarImage})
					}
					if tt.extraContainers {
						template.Spec.Containers = append(template.Spec.Containers,
							corev1.Container{Name: "user-sidecar", Image: "docker.io/library/busybox:1.37"})
						template.Spec.InitContainers = []corev1.Container{{Name: "user-init", Image: "docker.io/library/alpine:3.21"}}
					}
					if len(template.Spec.Containers) > 0 {
						falco.Spec.PodTemplateSpec = template
					}
					before := falco.DeepCopy()
					defaultsBefore, err := json.Marshal(falcoDefs)
					require.NoError(t, err)

					result, err := generateApplyConfiguration(falco, kind, defaultsFor(falco, kind), "", "")
					require.NoError(t, err)
					assert.Equal(t, before, falco)
					defaultsAfterFirst, err := json.Marshal(falcoDefs)
					require.NoError(t, err)
					assert.Equal(t, defaultsBefore, defaultsAfterFirst)
					assert.Equal(t, kind, result.GetKind())
					containers := mustGetContainers(t, result)
					var main corev1.Container
					require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(
						mustFindContainer(t, containers, falcoDefs.ContainerName), &main))
					wantMain := registry + "/falcosecurity/falco:" + tt.wantTag
					if tt.mainImage != "" {
						wantMain = tt.mainImage
					} else {
						assert.Equal(t, tt.wantTag, instance.ResolveVersion(falco, falcoDefs))
					}
					assert.Equal(t, wantMain, main.Image)
					if tt.memory {
						assert.Equal(t, resource.MustParse("256Mi"), main.Resources.Requests[corev1.ResourceMemory])
					}
					if tt.env {
						assert.Contains(t, main.Env, corev1.EnvVar{Name: "CUSTOM", Value: "preserved"})
					}
					wantSidecar := registry + "/falcosecurity/artifact-operator:" + operatorversion.ArtifactOperatorTag
					if tt.sidecarImage != "" {
						wantSidecar = tt.sidecarImage
					}
					assert.Equal(t, wantSidecar, mustFindContainer(t, containers, falcoDefs.SidecarContainerName)["image"])
					initContainers, _, err := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "initContainers")
					require.NoError(t, err)
					wantInitContainers := 0
					if resources.FalcoSupportsReloadControl(instance.ResolveVersion(falco, falcoDefs)) {
						wantInitContainers++
						assert.Equal(t, wantSidecar, mustFindContainer(t, initContainers, "reload-control-init")["image"],
							"the init container must run the sidecar's image")
					}
					if tt.extraContainers {
						assert.Len(t, containers, 3)
						assert.Len(t, initContainers, wantInitContainers+1)
						assert.Equal(t, "docker.io/library/busybox:1.37", mustFindContainer(t, containers, "user-sidecar")["image"])
						assert.Equal(t, "docker.io/library/alpine:3.21", mustFindContainer(t, initContainers, "user-init")["image"])
					} else {
						assert.Len(t, containers, 2)
						assert.Len(t, initContainers, wantInitContainers)
					}

					first := result.DeepCopy()
					repeated, err := generateApplyConfiguration(falco, kind, defaultsFor(falco, kind), "", "")
					require.NoError(t, err)
					assert.Equal(t, first, result)
					assert.Equal(t, first, repeated)
					assert.Equal(t, before, falco)
					defaultsAfter, err := json.Marshal(falcoDefs)
					require.NoError(t, err)
					assert.Equal(t, defaultsBefore, defaultsAfter)
				})
			}
		}
	}
}

// TestGenerateApplyConfigurationSidecarProbes verifies that the sidecar container retains its
// liveness/readiness probes, env vars, and volumeMounts after the merge.

func TestGenerateApplyConfigurationSidecarProbes(t *testing.T) {
	falco := newTestFalcoName()
	falco.Spec.Type = new(resources.ResourceTypeDeployment)

	result, err := generateApplyConfiguration(falco, resources.ResourceTypeDeployment, defaultsFor(falco, resources.ResourceTypeDeployment), "", "")
	require.NoError(t, err)

	containers := mustGetContainers(t, result)
	sidecar := mustFindContainer(t, containers, falcoDefs.SidecarContainerName)
	assert.NotNil(t, sidecar["livenessProbe"], "sidecar livenessProbe should survive merge")
	assert.NotNil(t, sidecar["readinessProbe"], "sidecar readinessProbe should survive merge")
	assert.NotNil(t, sidecar["env"], "sidecar env vars should survive merge")

	sidecarVolumeMounts, _, _ := unstructured.NestedSlice(sidecar, "volumeMounts")
	assert.NotEmpty(t, sidecarVolumeMounts, "sidecar should have volumeMounts")
}

// TestGenerateApplyConfigurationSidecarAppArmorProfile verifies that the sidecar sets no AppArmor profile
// unless the flag enables it, that a user-supplied profile replaces the flag's, and that the rest of the
// security context survives. The flag does not apply to a Deployment, whose Falco is unprivileged by default.
func TestGenerateApplyConfigurationSidecarAppArmorProfile(t *testing.T) {
	tests := []struct {
		name          string
		unconfined    bool
		userProfile   *corev1.AppArmorProfile
		userWritable  bool
		wantType      string
		wantLocalhost string
	}{
		{
			name: "no profile when the flag is off",
		},
		{
			name:       "unconfined when the flag is on",
			unconfined: true,
			wantType:   string(corev1.AppArmorProfileTypeUnconfined),
		},
		{
			name:       "user profile overrides the flag",
			unconfined: true,
			userProfile: &corev1.AppArmorProfile{
				Type:             corev1.AppArmorProfileTypeLocalhost,
				LocalhostProfile: new("artifact-operator"),
			},
			wantType:      string(corev1.AppArmorProfileTypeLocalhost),
			wantLocalhost: "artifact-operator",
		},
		{
			name:        "user RuntimeDefault overrides the flag",
			unconfined:  true,
			userProfile: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeRuntimeDefault},
			wantType:    string(corev1.AppArmorProfileTypeRuntimeDefault),
		},
		{
			name:         "flag profile is kept when the user changes other securityContext fields",
			unconfined:   true,
			userWritable: true,
			wantType:     string(corev1.AppArmorProfileTypeUnconfined),
		},
		{
			name:        "user profile applies when the flag is off",
			userProfile: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined},
			wantType:    string(corev1.AppArmorProfileTypeUnconfined),
		},
	}

	for _, resourceType := range []string{resources.ResourceTypeDaemonSet, resources.ResourceTypeDeployment} {
		for _, tt := range tests {
			t.Run(resourceType+"/"+tt.name, func(t *testing.T) {
				t.Cleanup(func() { falcoDefs.SidecarContainers[0].SecurityContext.AppArmorProfile = nil })
				resources.SetArtifactOperatorAppArmorUnconfined(tt.unconfined)

				falco := newTestFalcoName()
				falco.Spec.Type = new(resourceType)
				if tt.userProfile != nil || tt.userWritable {
					securityContext := &corev1.SecurityContext{AppArmorProfile: tt.userProfile}
					if tt.userWritable {
						securityContext.ReadOnlyRootFilesystem = new(false)
					}
					falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{
								Name:            falcoDefs.SidecarContainerName,
								SecurityContext: securityContext,
							}},
						},
					}
				}

				result, err := generateApplyConfiguration(falco, resourceType, defaultsFor(falco, resourceType), "", "")
				require.NoError(t, err)
				require.Equal(t, resourceType, result.GetKind())

				sidecar := mustFindContainer(t, mustGetContainers(t, result), falcoDefs.SidecarContainerName)
				gotType, _, _ := unstructured.NestedString(sidecar, "securityContext", "appArmorProfile", "type")
				wantType := tt.wantType
				if resourceType == resources.ResourceTypeDeployment && tt.userProfile == nil {
					wantType = ""
				}
				assert.Equal(t, wantType, gotType)
				gotLocalhost, _, _ := unstructured.NestedString(sidecar, "securityContext", "appArmorProfile", "localhostProfile")
				assert.Equal(t, tt.wantLocalhost, gotLocalhost)
				_, hasRunAsUser, _ := unstructured.NestedFieldNoCopy(sidecar, "securityContext", "runAsUser")
				assert.True(t, hasRunAsUser, "runAsUser default should survive the merge")
				gotReadOnly, _, _ := unstructured.NestedBool(sidecar, "securityContext", "readOnlyRootFilesystem")
				assert.Equal(t, !tt.userWritable, gotReadOnly, "read-only by default, unless the user says otherwise")
				drop, _, _ := unstructured.NestedStringSlice(sidecar, "securityContext", "capabilities", "drop")
				assert.Equal(t, []string{"ALL"}, drop, "the default capabilities should survive the merge")
				escalation, found, _ := unstructured.NestedBool(sidecar, "securityContext", "allowPrivilegeEscalation")
				assert.True(t, found && !escalation, "privilege escalation stays off")
				seccomp, _, _ := unstructured.NestedString(sidecar, "securityContext", "seccompProfile", "type")
				assert.Equal(t, string(corev1.SeccompProfileTypeRuntimeDefault), seccomp)
			})
		}
	}
}

// TestGenerateApplyConfigurationMTLSWithUserSidecarOverride verifies that applyArtifactClientCertOverlay
// merges mTLS volume mounts into an existing, user-customized artifact-operator sidecar container
// rather than appending a duplicate entry.
func TestGenerateApplyConfigurationMTLSWithUserSidecarOverride(t *testing.T) {
	falco := newTestFalcoName()
	falco.Spec.Type = new(resources.ResourceTypeDaemonSet)
	falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "falco", Image: "docker.io/my-registry/falco-supervisor:0.44.1"},
				{Name: falcoDefs.SidecarContainerName, Image: "docker.io/my-registry/artifact-operator:latest", ImagePullPolicy: corev1.PullNever},
			},
			ShareProcessNamespace: new(true),
		},
	}

	result, err := generateApplyConfiguration(
		falco, resources.ResourceTypeDaemonSet, defaultsFor(falco, resources.ResourceTypeDaemonSet),
		"test-f-artifact-client-tls", "test-falco-operator-artifact-ca-bundle",
	)
	require.NoError(t, err)

	containers := mustGetContainers(t, result)
	var sidecarCount int
	for _, c := range containers {
		cm, ok := c.(map[string]any)
		require.True(t, ok)
		if cm["name"] == falcoDefs.SidecarContainerName {
			sidecarCount++
		}
	}
	require.Equal(t, 1, sidecarCount, "artifact-operator must appear exactly once")

	sidecar := mustFindContainer(t, containers, falcoDefs.SidecarContainerName)
	assert.Equal(t, "docker.io/my-registry/artifact-operator:latest", sidecar["image"], "user's own image override must survive the merge")

	volumeMounts, _, _ := unstructured.NestedSlice(sidecar, "volumeMounts")
	var hasClientCertMount, hasTrustBundleMount bool
	for _, vm := range volumeMounts {
		vmm, ok := vm.(map[string]any)
		require.True(t, ok)
		switch vmm["name"] {
		case "artifact-client-certs":
			hasClientCertMount = true
		case "artifact-server-trust":
			hasTrustBundleMount = true
		}
	}
	assert.True(t, hasClientCertMount, "mTLS client cert volume mount should still be added")
	assert.True(t, hasTrustBundleMount, "mTLS CA trust bundle volume mount should still be added")
}

// TestGenerateApplyConfigurationConfigMapVolume verifies that the configmap volume and its
// volumeMount are added to the generated pod spec.
func TestGenerateApplyConfigurationConfigMapVolume(t *testing.T) {
	falco := newTestFalcoName()
	falco.Spec.Type = new(resources.ResourceTypeDeployment)

	result, err := generateApplyConfiguration(falco, resources.ResourceTypeDeployment, defaultsFor(falco, resources.ResourceTypeDeployment), "", "")
	require.NoError(t, err)

	volumes, _, _ := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "volumes")

	configMapVolumeFound := false
	for _, v := range volumes {
		vm := v.(map[string]any)
		if vm["name"] == falcoDefs.ConfigMapVolume.VolumeName {
			configMapVolumeFound = true
			cmSrc, _, _ := unstructured.NestedMap(vm, "configMap")
			assert.Equal(t, "test-f", cmSrc["name"], "configMap volume should reference the CR name")
			break
		}
	}
	assert.True(t, configMapVolumeFound, "configMap volume %q should be present", falcoDefs.ConfigMapVolume.VolumeName)

	containers := mustGetContainers(t, result)
	mainContainer := mustFindContainer(t, containers, falcoDefs.ContainerName)
	volumeMounts, _, _ := unstructured.NestedSlice(mainContainer, "volumeMounts")

	configMapMountFound := false
	for _, vm := range volumeMounts {
		m := vm.(map[string]any)
		if m["name"] == falcoDefs.ConfigMapVolume.VolumeName {
			configMapMountFound = true
			assert.Equal(t, falcoDefs.ConfigMapVolume.MountPath, m["mountPath"])
			assert.Equal(t, falcoDefs.ConfigMapVolume.SubPath, m["subPath"])
			break
		}
	}
	assert.True(t, configMapMountFound, "configMap volumeMount should be present")
}

const (
	reloadSocketEnv     = "FALCO_RELOAD_SOCKET"
	reloadSocketDir     = "/run/falco"
	reloadInitContainer = "reload-control-init"
	reloadInitArg       = "--prepare-reload-socket-dir=" + reloadSocketDir
	// falcoWithSocket and falcoWithoutSocket are Falco versions on either side of the reload_control listener.
	falcoWithSocket    = "0.45.0"
	falcoWithoutSocket = "0.44.1"
)

// TestGenerateApplyConfigurationReloadControl verifies that only Falco versions with the
// reload_control listener get the socket's volume, its init container and the sidecar's
// FALCO_RELOAD_SOCKET variable, in place of the shared PID namespace.
func TestGenerateApplyConfigurationReloadControl(t *testing.T) {
	const volume = "falco-reload-control"
	const testDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	hasMount := func(t *testing.T, container map[string]any) bool {
		t.Helper()
		mounts, _, err := unstructured.NestedSlice(container, "volumeMounts")
		require.NoError(t, err)
		for _, m := range mounts {
			if m.(map[string]any)["name"] == volume {
				return true
			}
		}
		return false
	}
	socketEnv := func(t *testing.T, sidecar map[string]any) any {
		t.Helper()
		env, _, err := unstructured.NestedSlice(sidecar, "env")
		require.NoError(t, err)
		for _, e := range env {
			if e.(map[string]any)["name"] == reloadSocketEnv {
				return e.(map[string]any)["value"]
			}
		}
		return nil
	}

	const customTagImage = "registry.example.com/falco:my-build"

	tests := []struct {
		name    string
		version string
		// image is the falco container image set in spec.podTemplateSpec, if any.
		image string
		// wantSocket is whether the pod is set up for reloads through the socket.
		wantSocket bool
	}{
		{name: "0.45 reloads through the socket", version: falcoWithSocket, wantSocket: true},
		{name: "0.44 keeps SIGHUP", version: falcoWithoutSocket},
		{name: "latest always reloads through the socket", version: "0.44.0", image: "registry.example.com/falco:latest", wantSocket: true},
		{name: "latest as the declared version reloads through the socket", version: "latest", wantSocket: true},
		{name: "a custom tag declared as 0.44 keeps SIGHUP", version: "0.44.2", image: customTagImage},
		{
			name: "a digest declared as 0.45 reloads through the socket", version: "0.45.1",
			image: "registry.example.com/falco@sha256:" + testDigest, wantSocket: true,
		},
		{name: "a custom tag with no declared version keeps SIGHUP", image: customTagImage},
		{name: "a digest with no declared version keeps SIGHUP", image: "registry.example.com/falco@sha256:" + testDigest},
		{name: "a declared tag that is not a version keeps SIGHUP", version: "my-build"},
		{name: "a version tag wins over the declared version", version: "0.45.3", image: "registry.example.com/falco:0.44.3"},
	}

	for _, tt := range tests {
		for _, kind := range []string{resources.ResourceTypeDaemonSet, resources.ResourceTypeDeployment} {
			t.Run(tt.name+"/"+kind, func(t *testing.T) {
				falco := newTestFalcoName()
				falco.Spec.Type = new(kind)
				if tt.version != "" {
					falco.Spec.Version = new(tt.version)
				}
				if tt.image != "" {
					falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: falcoDefs.ContainerName, Image: tt.image}},
					}}
				}

				result, err := generateApplyConfiguration(falco, kind, defaultsFor(falco, kind), "", "")
				require.NoError(t, err)

				containers := mustGetContainers(t, result)
				sidecar := mustFindContainer(t, containers, falcoDefs.SidecarContainerName)
				assert.Equal(t, tt.wantSocket, hasMount(t, mustFindContainer(t, containers, "falco")))
				assert.Equal(t, tt.wantSocket, hasMount(t, sidecar))
				initContainers, _, err := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "initContainers")
				require.NoError(t, err)
				if tt.wantSocket {
					assert.Equal(t, "/run/falco/control.sock", socketEnv(t, sidecar))
					init := mustFindContainer(t, initContainers, reloadInitContainer)
					assert.Equal(t, []any{reloadInitArg}, init["args"])
					assert.True(t, hasMount(t, init))
				} else {
					assert.Nil(t, socketEnv(t, sidecar))
					assert.Empty(t, initContainers)
				}

				sharedPID, _, err := unstructured.NestedBool(result.Object, "spec", "template", "spec", "shareProcessNamespace")
				require.NoError(t, err)
				assert.Equal(t, !tt.wantSocket, sharedPID, "only reloads with SIGHUP need the shared PID namespace")
			})
		}
	}
}

const hostPIDSharingError = "hostPID and shareProcessNamespace in spec.podTemplateSpec.spec cannot both be true"

// hostPID needs reloads through the socket. With SIGHUP the sidecar would look for Falco among all
// the processes of the node, whichever setting makes it use SIGHUP.
func TestGenerateApplyConfigurationHostPID(t *testing.T) {
	const customImage, blankFlag = "registry.example.com/falco:my-build", "--falco-reload-socket="
	const unrelatedFlag, variable, expansion = "--zap-log-level=debug", "AAA", "$(AAA)"
	tests := []struct {
		name, version, image string
		shareProcessNS       *bool
		sidecar              *corev1.Container
		wantRefused          string
	}{
		{name: "default version"},
		{name: "version with the socket", version: falcoWithSocket},
		{name: "custom tag declared with the socket", image: customImage, version: falcoWithSocket},
		{name: "version without the socket", version: falcoWithoutSocket, wantRefused: strconv.Quote(falcoWithoutSocket)},
		{name: "version without the socket, not sharing", version: falcoWithoutSocket, shareProcessNS: new(false),
			wantRefused: strconv.Quote(falcoWithoutSocket)},
		{name: "not sharing", version: falcoWithSocket, shareProcessNS: new(false)},
		{name: "sharing", version: falcoWithSocket, shareProcessNS: new(true), wantRefused: hostPIDSharingError},
		{name: "custom tag not declared", image: customImage, wantRefused: strconv.Quote("my-build")},
		{name: "custom tag as the version", version: "my-build", wantRefused: "set the image on the falco container"},
		{name: "another socket path", version: falcoWithSocket,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: reloadSocketEnv, Value: "/run/falco/other.sock"}}}},
		{name: "unrelated sidecar settings", version: falcoWithSocket,
			sidecar: &corev1.Container{Args: []string{unrelatedFlag}, Env: []corev1.EnvVar{{Name: variable, Value: "x"}}}},
		{name: "socket blanked", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: reloadSocketEnv}}}},
		{name: "socket blanked next to another variable", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: variable, Value: "x"}, {Name: reloadSocketEnv}}}},
		{name: "socket from elsewhere", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: reloadSocketEnv, ValueFrom: &corev1.EnvVarSource{
				FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['socket']"}}}}}},
		{name: "socket blanked by a flag", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{blankFlag}}},
		{name: "socket blanked by a later flag", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{unrelatedFlag, blankFlag}}},
		{name: "socket blanked by a single-dash flag", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{"-falco-reload-socket="}}},
		{name: "socket blanked by a flag and a separate value", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{"--falco-reload-socket", ""}}},
		{name: "socket blanked by a flag in the command", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Command: []string{"/usr/bin/manager", blankFlag}}},
		{name: "socket unset by the command", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Command: []string{"sh", "-c", "unset FALCO_RELOAD_SOCKET; exec /usr/bin/manager"}}},
		{name: "socket expanded from a variable", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: variable}, {Name: reloadSocketEnv, Value: expansion}}}},
		{name: "socket partly expanded from a variable", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Env: []corev1.EnvVar{{Name: variable}, {Name: reloadSocketEnv, Value: "/run/" + expansion}}}},
		{name: "flag expanded from a variable", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{expansion}, Env: []corev1.EnvVar{{Name: variable, Value: blankFlag}}}},
		{name: "flag name expanded from a variable", version: falcoWithSocket, wantRefused: reloadSocketEnv,
			sidecar: &corev1.Container{Args: []string{"--$(AAA)"}, Env: []corev1.EnvVar{{Name: variable, Value: "falco-reload-socket="}}}},
		{name: "value of another flag expanded from a variable", version: falcoWithSocket,
			sidecar: &corev1.Container{Args: []string{"--zap-log-level=$(LEVEL)"}, Env: []corev1.EnvVar{{Name: "LEVEL", Value: "debug"}}}},
	}
	for _, resourceType := range []string{resources.ResourceTypeDaemonSet, resources.ResourceTypeDeployment} {
		for _, tt := range tests {
			t.Run(resourceType+"/"+tt.name, func(t *testing.T) {
				falco := newTestFalcoName()
				if tt.version != "" {
					falco.Spec.Version = new(tt.version)
				}
				falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
					HostPID: true, ShareProcessNamespace: tt.shareProcessNS,
				}}
				if tt.image != "" {
					falco.Spec.PodTemplateSpec.Spec.Containers = []corev1.Container{{Name: falcoDefs.ContainerName, Image: tt.image}}
				}
				if tt.sidecar != nil {
					sidecar := tt.sidecar.DeepCopy()
					sidecar.Name = falcoDefs.SidecarContainerName
					falco.Spec.PodTemplateSpec.Spec.Containers = append(falco.Spec.PodTemplateSpec.Spec.Containers, *sidecar)
				}

				result, err := generateApplyConfiguration(falco, resourceType, defaultsFor(falco, resourceType), "", "")
				if tt.wantRefused != "" {
					require.ErrorContains(t, err, "hostPID")
					require.ErrorContains(t, err, tt.wantRefused)
					return
				}
				require.NoError(t, err)
				podSpec, _, err := unstructured.NestedMap(result.Object, "spec", "template", "spec")
				require.NoError(t, err)
				assert.Equal(t, true, podSpec["hostPID"])
				assert.NotEqual(t, true, podSpec["shareProcessNamespace"], "Kubernetes refuses it together with hostPID")
			})
		}
	}
}

// The reload control setup is part of the defaults, so spec.podTemplateSpec is merged over it field by field.
// An entry for the reload control init container only adjusts the one the operator defines. A
// Falco without the socket has none, and what the entry holds is not a container that can run.
func TestGenerateApplyConfigurationReloadControlInitOverrideWithoutSocket(t *testing.T) {
	for _, image := range []string{"", "registry.example.com/artifact-operator:custom"} {
		falco := newTestFalcoName()
		falco.Spec.Version = new(falcoWithoutSocket)
		falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{
				{Name: reloadInitContainer, Image: image, Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("32Mi")},
				}},
				{Name: "mine", Image: "busybox"},
			},
		}}

		result, err := generateApplyConfiguration(falco, resources.ResourceTypeDaemonSet, defaultsFor(falco, resources.ResourceTypeDaemonSet), "", "")
		require.NoError(t, err)

		initContainers, _, err := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "initContainers")
		require.NoError(t, err)
		names := make([]any, 0, len(initContainers))
		for _, c := range initContainers {
			names = append(names, c.(map[string]any)["name"])
		}
		assert.NotContains(t, names, reloadInitContainer)
		assert.Contains(t, names, "mine", "the user's own init containers are kept")
	}
}

func TestGenerateApplyConfigurationReloadControlUserOverrides(t *testing.T) {
	const userVolume, userSocket = "mine", "/custom/control.sock"
	const userSidecarImage = "registry.example.com/artifact-operator:custom"
	falco := newTestFalcoName()
	falco.Spec.Version = new(falcoWithSocket)
	falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
		Volumes: []corev1.Volume{{Name: userVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}},
		InitContainers: []corev1.Container{{
			Name: reloadInitContainer,
			Resources: corev1.ResourceRequirements{
				Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("32Mi")},
			},
		}},
		Containers: []corev1.Container{
			{
				Name:         falcoDefs.ContainerName,
				VolumeMounts: []corev1.VolumeMount{{Name: userVolume, MountPath: reloadSocketDir}},
			},
			{
				Name:  falcoDefs.SidecarContainerName,
				Image: userSidecarImage, ImagePullPolicy: corev1.PullNever,
				Env: []corev1.EnvVar{{Name: reloadSocketEnv, Value: userSocket}},
			},
		},
	}}

	result, err := generateApplyConfiguration(falco, resources.ResourceTypeDaemonSet, defaultsFor(falco, resources.ResourceTypeDaemonSet), "", "")
	require.NoError(t, err)

	initContainers, _, err := unstructured.NestedSlice(result.Object, "spec", "template", "spec", "initContainers")
	require.NoError(t, err)
	init := mustFindContainer(t, initContainers, reloadInitContainer)
	assert.Equal(t, userSidecarImage, init["image"], "the init container runs the sidecar's image")
	assert.Equal(t, "Never", init["imagePullPolicy"])
	assert.Equal(t, []any{reloadInitArg}, init["args"])
	assert.NotEmpty(t, init["volumeMounts"])
	limit, _, err := unstructured.NestedString(init, "resources", "limits", "memory")
	require.NoError(t, err)
	assert.Equal(t, "32Mi", limit)

	containers := mustGetContainers(t, result)
	env, _, err := unstructured.NestedSlice(mustFindContainer(t, containers, falcoDefs.SidecarContainerName), "env")
	require.NoError(t, err)
	var sockets []any
	for _, e := range env {
		if e.(map[string]any)["name"] == reloadSocketEnv {
			sockets = append(sockets, e.(map[string]any)["value"])
		}
	}
	assert.Equal(t, []any{userSocket}, sockets)

	mounts, _, err := unstructured.NestedSlice(mustFindContainer(t, containers, falcoDefs.ContainerName), "volumeMounts")
	require.NoError(t, err)
	var atSocketDir []any
	for _, m := range mounts {
		if m.(map[string]any)["mountPath"] == reloadSocketDir {
			atSocketDir = append(atSocketDir, m.(map[string]any)["name"])
		}
	}
	assert.Equal(t, []any{userVolume}, atSocketDir)

	// An image set on the init container itself is kept.
	falco.Spec.PodTemplateSpec.Spec.InitContainers[0].Image = "registry.example.com/init:custom"
	result, err = generateApplyConfiguration(falco, resources.ResourceTypeDaemonSet, defaultsFor(falco, resources.ResourceTypeDaemonSet), "", "")
	require.NoError(t, err)
	initContainers, _, err = unstructured.NestedSlice(result.Object, "spec", "template", "spec", "initContainers")
	require.NoError(t, err)
	assert.Equal(t, "registry.example.com/init:custom", mustFindContainer(t, initContainers, reloadInitContainer)["image"])
}

func TestGenerateApplyConfigurationDriver(t *testing.T) {
	modernEBPF := &instancev1alpha1.FalcoDriver{Kind: instancev1alpha1.DriverKindModernEBPF}
	podSpec := func(t *testing.T, falco *instancev1alpha1.Falco) *corev1.PodSpec {
		t.Helper()
		result, err := generateApplyConfiguration(falco, resources.ResourceTypeDeployment, defaultsFor(falco, resources.ResourceTypeDeployment), "", "")
		require.NoError(t, err)
		spec, err := podSpecOf(result)
		require.NoError(t, err)
		return spec
	}
	falcoContainer := func(t *testing.T, spec *corev1.PodSpec) *corev1.Container {
		t.Helper()
		for i := range spec.Containers {
			if spec.Containers[i].Name == falcoDefs.ContainerName {
				return &spec.Containers[i]
			}
		}
		require.Fail(t, "no falco container")
		return nil
	}

	t.Run("unset keeps the defaults of the version on a DaemonSet", func(t *testing.T) {
		for _, version := range []string{falcoWithSocket, falcoWithoutSocket} {
			falco := newTestFalcoName()
			falco.Spec.Version = new(version)
			assert.Equal(t, resources.FalcoDefaultsFor(version), defaultsFor(falco, resources.ResourceTypeDaemonSet).effective)
		}
	})

	t.Run("a Deployment has no host access with nodriver, set or not", func(t *testing.T) {
		for _, driver := range []*instancev1alpha1.FalcoDriver{nil, {Kind: instancev1alpha1.DriverKindNoDriver}} {
			falco := newTestFalcoName()
			falco.Spec.Driver = driver
			spec := podSpec(t, falco)
			for i := range spec.Volumes {
				assert.Nil(t, spec.Volumes[i].HostPath, spec.Volumes[i].Name)
			}
			assert.Nil(t, falcoContainer(t, spec).SecurityContext)
		}
	})

	t.Run("a Deployment with a syscall driver keeps its host access", func(t *testing.T) {
		falco := newTestFalcoName()
		falco.Spec.Driver = modernEBPF
		assert.Equal(t, new(true), falcoContainer(t, podSpec(t, falco)).SecurityContext.Privileged)
	})

	t.Run("podTemplateSpec is merged over the driver", func(t *testing.T) {
		falco := newTestFalcoName()
		falco.Spec.Driver = &instancev1alpha1.FalcoDriver{Kind: instancev1alpha1.DriverKindNoDriver}
		falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{Name: "audit", VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/audit"}}}},
			Containers: []corev1.Container{{
				Name:            falcoDefs.ContainerName,
				SecurityContext: &corev1.SecurityContext{Privileged: new(true)},
				VolumeMounts:    []corev1.VolumeMount{{Name: "audit", MountPath: "/audit"}},
			}},
		}}
		spec := podSpec(t, falco)
		container := falcoContainer(t, spec)
		require.NotNil(t, container.SecurityContext)
		assert.Equal(t, new(true), container.SecurityContext.Privileged)
		assert.Contains(t, container.VolumeMounts, corev1.VolumeMount{Name: "audit", MountPath: "/audit"})
	})

	t.Run("mounting a default host volume by name needs a driver that has it", func(t *testing.T) {
		etcVolume := corev1.Volume{Name: "etc-fs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}}}
		for _, tt := range []struct {
			name         string
			resourceType string
			driver       *instancev1alpha1.FalcoDriver
			volume       string
			init         bool
			volumes      []corev1.Volume
			wantErr      bool
		}{
			{name: "Deployment without driver", resourceType: resources.ResourceTypeDeployment, volume: "etc-fs", wantErr: true},
			{name: "init container", resourceType: resources.ResourceTypeDeployment, volume: "etc-fs", init: true, wantErr: true},
			{name: "volume added by the user", resourceType: resources.ResourceTypeDeployment, volume: "etc-fs", volumes: []corev1.Volume{etcVolume}},
			{name: "driver that has it", resourceType: resources.ResourceTypeDeployment, driver: modernEBPF, volume: "etc-fs"},
			{name: "DaemonSet whose driver drops it", resourceType: resources.ResourceTypeDaemonSet, driver: modernEBPF, volume: "boot-fs", wantErr: true},
			{name: "DaemonSet without driver", resourceType: resources.ResourceTypeDaemonSet, volume: "boot-fs"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				falco := newTestFalcoName()
				falco.Spec.Driver = tt.driver
				container := corev1.Container{Name: falcoDefs.ContainerName, VolumeMounts: []corev1.VolumeMount{{Name: tt.volume, MountPath: "/mine"}}}
				spec := corev1.PodSpec{Volumes: tt.volumes}
				if tt.init {
					container.Name = "setup"
					spec.InitContainers = []corev1.Container{container}
				} else {
					spec.Containers = []corev1.Container{container}
				}
				falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: spec}
				_, err := generateApplyConfiguration(falco, tt.resourceType, defaultsFor(falco, tt.resourceType), "", "")
				if !tt.wantErr {
					require.NoError(t, err)
					return
				}
				require.ErrorContains(t, err, "container "+container.Name)
				require.ErrorContains(t, err, "volume "+tt.volume)
			})
		}
	})

	t.Run("changing the source of a default host volume needs a driver that mounts it", func(t *testing.T) {
		hostPath := func(name string) corev1.Volume {
			return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/custom"}}}
		}
		for _, tt := range []struct {
			name         string
			resourceType string
			driver       *instancev1alpha1.FalcoDriver
			volume       string
			mounts       []corev1.VolumeMount
			wantErr      bool
		}{
			{name: "Deployment without driver", resourceType: resources.ResourceTypeDeployment, volume: "containerd-socket", wantErr: true},
			{name: "DaemonSet whose driver drops it", resourceType: resources.ResourceTypeDaemonSet, driver: modernEBPF, volume: "boot-fs", wantErr: true},
			{name: "mounted by the user too", resourceType: resources.ResourceTypeDeployment, volume: "containerd-socket",
				mounts: []corev1.VolumeMount{{Name: "containerd-socket", MountPath: "/host/run/containerd/"}}},
			{name: "driver that mounts it", resourceType: resources.ResourceTypeDeployment, driver: modernEBPF, volume: "containerd-socket"},
			{name: "DaemonSet without driver", resourceType: resources.ResourceTypeDaemonSet, volume: "containerd-socket"},
			{name: "default mount replaced with another volume", resourceType: resources.ResourceTypeDaemonSet, driver: modernEBPF, volume: "mine",
				mounts: []corev1.VolumeMount{{Name: "mine", MountPath: "/host/etc"}}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				falco := newTestFalcoName()
				falco.Spec.Driver = tt.driver
				falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
					Volumes:    []corev1.Volume{hostPath(tt.volume)},
					Containers: []corev1.Container{{Name: falcoDefs.ContainerName, VolumeMounts: tt.mounts}},
				}}
				_, err := generateApplyConfiguration(falco, tt.resourceType, defaultsFor(falco, tt.resourceType), "", "")
				if tt.wantErr {
					require.ErrorContains(t, err, "sets the volume "+tt.volume)
					return
				}
				require.NoError(t, err)
			})
		}
	})

	t.Run("HOST_ROOT can be set back with nodriver", func(t *testing.T) {
		falco := newTestFalcoName()
		hostRoot := corev1.EnvVar{Name: "HOST_ROOT", Value: "/host"}
		falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: falcoDefs.ContainerName, Env: []corev1.EnvVar{hostRoot}}},
		}}
		assert.Contains(t, falcoContainer(t, podSpec(t, falco)).Env, hostRoot)
	})
}
