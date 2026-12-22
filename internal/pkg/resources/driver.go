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
	"regexp"
	"slices"

	corev1 "k8s.io/api/core/v1"

	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
)

const procVolumeName = "proc-fs"

var engineKindRegexp = regexp.MustCompile(`(?m)^(engine:\n\s+kind: ).*$`)

// syscallHostVolumes are the hostPath volumes of every driver that collects syscalls: procfs, the
// user database that resolves user names, and the container runtime sockets.
var syscallHostVolumes = []string{
	procVolumeName, "etc-fs",
	"docker-socket", "containerd-socket", "crio-socket", "host-containerd-socket", "k3s-containerd-socket",
}

// driverHostVolumes lists the hostPath volumes each driver needs. The mounts of /boot, /lib/modules
// and /usr are in none of them: they serve to build a driver, which the operator does not do.
var driverHostVolumes = map[string][]string{
	instancev1alpha1.DriverKindModernEBPF: append([]string{"sys-kernel-fs"}, syscallHostVolumes...),
	instancev1alpha1.DriverKindKmod:       append([]string{"dev-fs", "sys-fs"}, syscallHostVolumes...),
	instancev1alpha1.DriverKindNoDriver:   nil,
}

// WithDriver returns a copy of defs for a Falco that uses the given driver kind: engine.kind is set
// to it, and the host access of the Falco container is reduced to what the driver needs.
func WithDriver(defs *InstanceDefaults, kind string) *InstanceDefaults {
	result := *defs

	dropped := map[string]bool{}
	result.Volumes = slices.DeleteFunc(slices.Clone(defs.Volumes), func(v corev1.Volume) bool {
		drop := v.HostPath != nil && !slices.Contains(driverHostVolumes[kind], v.Name)
		dropped[v.Name] = drop
		return drop
	})
	result.VolumeMounts = slices.DeleteFunc(slices.Clone(defs.VolumeMounts), func(m corev1.VolumeMount) bool {
		return dropped[m.Name]
	})
	for i := range result.VolumeMounts {
		if result.VolumeMounts[i].Name == procVolumeName {
			result.VolumeMounts[i].ReadOnly = true
		}
	}

	result.ConfigMapData = make(map[string]map[string]string, len(defs.ConfigMapData))
	for workloadType, data := range defs.ConfigMapData {
		data = maps.Clone(data)
		data[falcoConfigMapKey] = engineKindRegexp.ReplaceAllString(data[falcoConfigMapKey], "${1}"+kind)
		result.ConfigMapData[workloadType] = data
	}

	if kind != instancev1alpha1.DriverKindNoDriver {
		return &result
	}

	result.SecurityContext = nil

	// The Falco image sets HOST_ROOT to /host and Falco exits when /host/proc does not exist, so the
	// variable has to be emptied rather than left out. Falco then reads the machine information that
	// plugins_hostinfo gives to plugin events, such as evt.hostname, from its own /proc.
	result.EnvVars = slices.Clone(defs.EnvVars)
	for i := range result.EnvVars {
		if result.EnvVars[i].Name == "HOST_ROOT" {
			result.EnvVars[i].Value = ""
		}
	}

	// The sidecar only needs the Unconfined AppArmor profile to signal a privileged Falco, and the
	// Baseline Pod Security Standard forbids it.
	result.SidecarContainers = slices.Clone(defs.SidecarContainers)
	for i := range result.SidecarContainers {
		if sc := result.SidecarContainers[i].SecurityContext; sc != nil {
			sc = sc.DeepCopy()
			sc.AppArmorProfile = nil
			result.SidecarContainers[i].SecurityContext = sc
		}
	}
	return &result
}
