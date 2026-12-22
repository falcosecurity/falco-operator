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
	"errors"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/compat"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
)

// generateApplyConfiguration builds the desired Deployment/DaemonSet for falco. When
// artifactClientCertSecretName is non-empty, the artifact-operator sidecar's pod spec gains the
// matching per-instance mTLS Secret + CA bundle ConfigMap volume mounts + env vars (see
// resources.WithArtifactClientCertOverlay); empty means mTLS is disabled for this instance. Falco
// versions with the reload_control listener get the pod spec the sidecar needs to reload them
// through its socket (see resources.FalcoDefaultsFor) instead of the shared PID namespace.
//
// A pod in the host PID namespace is refused unless it reloads Falco that way (see checkHostPID).
func generateApplyConfiguration(
	falco *instancev1alpha1.Falco, resourceType, artifactClientCertSecretName, artifactCABundleConfigMapName string,
) (*unstructured.Unstructured, error) {
	version := instance.ResolveVersion(falco, resources.FalcoDefaults)
	defs := resources.FalcoDefaultsFor(version)

	baseResource, err := resources.GenerateWorkload(resourceType, &falco.ObjectMeta, defs)
	if err != nil {
		return nil, err
	}

	opts := resources.GenerateOverlayOptions(falco)
	if artifactClientCertSecretName != "" {
		opts = append(opts, resources.WithArtifactClientCertOverlay(artifactClientCertSecretName, artifactCABundleConfigMapName))
	}

	userOverlay, err := resources.GenerateUserOverlay(resourceType, falco.Name, defs, opts...)
	if err != nil {
		return nil, err
	}

	applyConfig, err := instance.MergeApplyConfiguration(resourceType, baseResource, userOverlay)
	if err != nil {
		return nil, err
	}
	if err := checkHostPID(applyConfig, version); err != nil {
		return nil, err
	}
	return applyConfig, nil
}

// checkHostPID refuses a workload whose pods run in the host PID namespace without reloading Falco
// through its socket. The sidecar would then send SIGHUP to the process named falco, and among all
// the processes of the node that can be the Falco of another pod. It looks at the merged workload,
// so it does not matter where a setting comes from.
func checkHostPID(workload *unstructured.Unstructured, falcoVersion string) error {
	content, _, err := unstructured.NestedMap(workload.Object, "spec", "template", "spec")
	if err != nil {
		return err
	}
	var podSpec corev1.PodSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(content, &podSpec); err != nil {
		return err
	}
	switch {
	case !podSpec.HostPID:
		return nil
	case !resources.FalcoSupportsReloadControl(falcoVersion):
		return fmt.Errorf("hostPID in spec.podTemplateSpec.spec requires Falco %s or later, found %q; "+
			"for a custom tag or a digest, set the image on the %s container in spec.podTemplateSpec and its Falco version in spec.version",
			compat.ReloadControlMinFalcoVersion, falcoVersion, resources.FalcoDefaults.ContainerName)
	case podSpec.ShareProcessNamespace != nil && *podSpec.ShareProcessNamespace:
		// The API server refuses this too, but only once a workload of the other type is deleted.
		return errors.New("hostPID and shareProcessNamespace in spec.podTemplateSpec.spec cannot both be true")
	case !sidecarHasReloadSocket(&podSpec):
		return fmt.Errorf("hostPID in spec.podTemplateSpec.spec requires the reload socket: on the %s container, "+
			"%s needs a literal value, and command, --falco-reload-socket and arguments named by a variable are not allowed",
			resources.FalcoDefaults.SidecarContainerName, resources.ReloadControlSocketEnv)
	}
	return nil
}

// sidecarHasReloadSocket reports whether the sidecar is sure to get the path of the reload socket.
// It is not when the path, or anything that takes precedence over it, is only known in the running
// container: a value taken from elsewhere (valueFrom) or expanded from a variable, a command, and
// an argument that is the socket's flag or whose name is expanded from a variable.
func sidecarHasReloadSocket(podSpec *corev1.PodSpec) bool {
	const expansion = "$("
	i := slices.IndexFunc(podSpec.Containers, func(c corev1.Container) bool { return c.Name == resources.FalcoDefaults.SidecarContainerName })
	if i < 0 || len(podSpec.Containers[i].Command) > 0 {
		return false
	}
	for _, arg := range podSpec.Containers[i].Args {
		name, _, _ := strings.Cut(arg, "=")
		if strings.Contains(name, "-falco-reload-socket") || strings.Contains(name, expansion) {
			return false
		}
	}
	return slices.ContainsFunc(podSpec.Containers[i].Env, func(e corev1.EnvVar) bool {
		return e.Name == resources.ReloadControlSocketEnv && e.Value != "" && !strings.Contains(e.Value, expansion)
	})
}
