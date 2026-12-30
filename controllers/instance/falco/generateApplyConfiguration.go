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
// The driver limits the host access of the Falco container (see defaultsFor).
//
// A pod in the host PID namespace is refused unless it reloads Falco that way (see checkHostPID), and
// so is one that still uses a host volume its driver leaves out (see checkDriverVolumes).
func generateApplyConfiguration(
	falco *instancev1alpha1.Falco, resourceType string, defaults resolvedDefaults,
	artifactClientCertSecretName, artifactCABundleConfigMapName string,
) (*unstructured.Unstructured, error) {
	baseResource, err := resources.GenerateWorkload(resourceType, &falco.ObjectMeta, defaults.effective)
	if err != nil {
		return nil, err
	}

	opts := resources.GenerateOverlayOptions(falco)
	if artifactClientCertSecretName != "" {
		opts = append(opts, resources.WithArtifactClientCertOverlay(artifactClientCertSecretName, artifactCABundleConfigMapName))
	}

	userOverlay, err := resources.GenerateUserOverlay(resourceType, falco.Name, defaults.effective, opts...)
	if err != nil {
		return nil, err
	}

	applyConfig, err := instance.MergeApplyConfiguration(resourceType, baseResource, userOverlay)
	if err != nil {
		return nil, err
	}
	podSpec, err := podSpecOf(applyConfig)
	if err != nil {
		return nil, err
	}
	if err := checkHostPID(podSpec, defaults.version); err != nil {
		return nil, err
	}
	if err := checkDriverVolumes(podSpec, defaults.effective, defaults.forVersion); err != nil {
		return nil, err
	}
	return applyConfig, nil
}

// podSpecOf returns the pod spec of a workload.
func podSpecOf(workload *unstructured.Unstructured) (*corev1.PodSpec, error) {
	content, _, err := unstructured.NestedMap(workload.Object, "spec", "template", "spec")
	if err != nil {
		return nil, err
	}
	podSpec := &corev1.PodSpec{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(content, podSpec); err != nil {
		return nil, err
	}
	return podSpec, nil
}

// checkDriverVolumes refuses a pod that still uses, by name, a default host volume its driver leaves
// out: spec.podTemplateSpec can mount one that is gone, or change the source of one whose default
// mount is gone. The API server refuses the first without telling why, and accepts the second with
// the volume unused. Neither is completed: that would restore host access the driver is meant to remove.
func checkDriverVolumes(podSpec *corev1.PodSpec, defs, versionDefs *resources.InstanceDefaults) error {
	hasVolume := func(volumes []corev1.Volume, name string) bool {
		return slices.ContainsFunc(volumes, func(v corev1.Volume) bool { return v.Name == name })
	}
	mountedBy := func(name string) string {
		for _, containers := range [][]corev1.Container{podSpec.InitContainers, podSpec.Containers} {
			for i := range containers {
				if slices.ContainsFunc(containers[i].VolumeMounts, func(m corev1.VolumeMount) bool { return m.Name == name }) {
					return containers[i].Name
				}
			}
		}
		return ""
	}
	const alternative = "or set spec.driver.kind to a driver that has it (a Deployment uses " + instancev1alpha1.DriverKindNoDriver + " by default)"
	for i := range versionDefs.Volumes {
		name := versionDefs.Volumes[i].Name
		if hasVolume(defs.Volumes, name) {
			continue
		}
		container, defined := mountedBy(name), hasVolume(podSpec.Volumes, name)
		switch {
		case container != "" && !defined:
			return fmt.Errorf("container %s in spec.podTemplateSpec mounts the volume %s, which Falco does not have with its driver; "+
				"add the volume to spec.podTemplateSpec.spec.volumes, %s", container, name, alternative)
		case container == "" && defined:
			return fmt.Errorf("spec.podTemplateSpec sets the volume %s, which Falco does not mount with its driver; "+
				"add its volumeMount to a container in spec.podTemplateSpec, %s", name, alternative)
		}
	}
	return nil
}

// checkHostPID refuses a workload whose pods run in the host PID namespace without reloading Falco
// through its socket. The sidecar would then send SIGHUP to the process named falco, and among all
// the processes of the node that can be the Falco of another pod. It looks at the merged pod spec,
// so it does not matter where a setting comes from.
func checkHostPID(podSpec *corev1.PodSpec, falcoVersion string) error {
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
	case !sidecarHasReloadSocket(podSpec):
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

// resolvedDefaults are the version and the defaults of a Falco (see defaultsFor).
type resolvedDefaults struct {
	// version is the resolved Falco version.
	version string
	// forVersion are the defaults of that version, before the driver is applied.
	forVersion *resources.InstanceDefaults
	// effective are the defaults the workload and the ConfigMap are generated from.
	effective *resources.InstanceDefaults
}

// defaultsFor resolves the version of falco and its defaults, before and after its driver is applied.
// Without spec.driver, a Deployment uses nodriver and a DaemonSet keeps the defaults of its version.
func defaultsFor(falco *instancev1alpha1.Falco, resourceType string) resolvedDefaults {
	version := instance.ResolveVersion(falco, resources.FalcoDefaults)
	defs := resources.FalcoDefaultsFor(version)
	defaults := resolvedDefaults{version: version, forVersion: defs, effective: defs}
	switch {
	case falco.Spec.Driver != nil:
		defaults.effective = resources.WithDriver(defs, falco.Spec.Driver.Kind)
	case resourceType == resources.ResourceTypeDeployment:
		defaults.effective = resources.WithDriver(defs, instancev1alpha1.DriverKindNoDriver)
	}
	return defaults
}
