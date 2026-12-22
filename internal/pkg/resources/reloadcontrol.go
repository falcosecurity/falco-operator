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

package resources

import (
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"

	"github.com/falcosecurity/falco-operator/internal/pkg/compat"
)

const (
	// reloadControlDir is the directory of the reload_control socket in the Falco and
	// artifact-operator containers. Nothing else may live in it.
	reloadControlDir = "/run/falco"
	// reloadControlSocket is the path Falco listens on. cmd/artifact/main.go reads it via
	// ReloadControlSocketEnv.
	reloadControlSocket = reloadControlDir + "/control.sock"

	// ReloadControlSocketEnv gives the sidecar the path of the socket. Without it the sidecar reloads
	// Falco with SIGHUP.
	ReloadControlSocketEnv = "FALCO_RELOAD_SOCKET"

	reloadControlVolumeName        = "falco-reload-control"
	reloadControlInitContainerName = "reload-control-init"

	// reloadControlFalcoConfig enables the listener. It is appended to the Falco configuration.
	reloadControlFalcoConfig = `reload_control:
  enabled: true
  socket: ` + reloadControlSocket + `
`
)

// FalcoSupportsReloadControl reports whether the given Falco version has the reload_control
// listener, through which the artifact-operator sidecar can request reloads without sharing
// Falco's PID namespace. The "latest" tag always has it, as it follows the latest release.
// Anything that is not a version keeps reloads with SIGHUP, which every Falco version supports.
func FalcoSupportsReloadControl(falcoVersion string) bool {
	return falcoVersion == compat.FalcoLatestTag || compat.FalcoHasReloadControl(falcoVersion)
}

// FalcoDefaultsFor returns the defaults of a Falco instance running the given Falco version.
//
// A version with the reload_control listener gets, on top of FalcoDefaults, everything reloads
// through its socket need: the listener enabled in the Falco configuration, a dedicated emptyDir
// for the socket shared by Falco and the sidecar, an init container that restricts that directory
// the way Falco requires, and the socket's path in the sidecar's environment. The pod then needs
// no shared PID namespace. These are defaults like any other, so spec.podTemplateSpec is merged
// over them.
func FalcoDefaultsFor(falcoVersion string) *InstanceDefaults {
	if !FalcoSupportsReloadControl(falcoVersion) {
		return FalcoDefaults
	}
	defs := *FalcoDefaults
	defs.ShareProcessNamespace = nil

	defs.ConfigMapData = make(map[string]map[string]string, len(FalcoDefaults.ConfigMapData))
	for workloadType, data := range FalcoDefaults.ConfigMapData {
		data = maps.Clone(data)
		data[falcoConfigMapKey] += reloadControlFalcoConfig
		defs.ConfigMapData[workloadType] = data
	}

	mount := corev1.VolumeMount{Name: reloadControlVolumeName, MountPath: reloadControlDir}
	defs.Volumes = append(slices.Clone(defs.Volumes), corev1.Volume{
		Name:         reloadControlVolumeName,
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	})
	defs.VolumeMounts = append(slices.Clone(defs.VolumeMounts), mount)

	defs.SidecarContainers = slices.Clone(defs.SidecarContainers)
	sidecar := &defs.SidecarContainers[0]
	sidecar.VolumeMounts = append(slices.Clone(sidecar.VolumeMounts),
		corev1.VolumeMount{Name: reloadControlVolumeName, MountPath: reloadControlDir, ReadOnly: true})
	sidecar.Env = append(slices.Clone(sidecar.Env), corev1.EnvVar{Name: ReloadControlSocketEnv, Value: reloadControlSocket})

	// The init container runs the sidecar's binary. followSidecarImage keeps it on the sidecar's
	// image when spec.podTemplateSpec sets one.
	defs.InitContainers = append(slices.Clone(defs.InitContainers), ContainerDefaults{
		ImageName: sidecar.ImageName,
		ImageTag:  sidecar.ImageTag,
		Container: corev1.Container{
			Name:            reloadControlInitContainerName,
			ImagePullPolicy: sidecar.ImagePullPolicy,
			Args:            []string{"--prepare-reload-socket-dir=" + reloadControlDir},
			VolumeMounts:    []corev1.VolumeMount{mount},
			// The kubelet creates the volume owned by root, and only its owner may change its mode.
			SecurityContext: rootWithoutPrivileges(),
		},
	})
	return &defs
}

// followSidecarImage makes the reload control init container use the image and pull policy that
// template sets on the sidecar, unless template sets them on the init container itself. Both run
// the same binary, and an instance that takes the sidecar from its own registry, or from a local
// build, cannot be assumed to reach the default image.
//
// When defs has no such init container, template's entry for it is dropped: it only adjusts a
// container the operator defines, and on its own it is not one that can run.
func followSidecarImage(defs *InstanceDefaults, template *corev1.PodTemplateSpec) {
	isInit := func(c corev1.Container) bool { return c.Name == reloadControlInitContainerName }
	if !slices.ContainsFunc(defs.InitContainers, func(c ContainerDefaults) bool { return c.Name == reloadControlInitContainerName }) {
		template.Spec.InitContainers = slices.DeleteFunc(template.Spec.InitContainers, isInit)
		return
	}
	sidecar := slices.IndexFunc(template.Spec.Containers, func(c corev1.Container) bool { return c.Name == defs.SidecarContainerName })
	if sidecar < 0 {
		return
	}
	image, pullPolicy := template.Spec.Containers[sidecar].Image, template.Spec.Containers[sidecar].ImagePullPolicy
	if image == "" && pullPolicy == "" {
		return
	}
	i := slices.IndexFunc(template.Spec.InitContainers, isInit)
	if i < 0 {
		template.Spec.InitContainers = append(template.Spec.InitContainers, corev1.Container{Name: reloadControlInitContainerName})
		i = len(template.Spec.InitContainers) - 1
	}
	initContainer := &template.Spec.InitContainers[i]
	if initContainer.Image == "" {
		initContainer.Image = image
	}
	if initContainer.ImagePullPolicy == "" {
		initContainer.ImagePullPolicy = pullPolicy
	}
}
