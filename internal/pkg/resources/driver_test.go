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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
)

func TestWithDriver(t *testing.T) {
	securityContext := FalcoDefaults.SidecarContainers[0].SecurityContext
	original := securityContext.AppArmorProfile
	t.Cleanup(func() { securityContext.AppArmorProfile = original })
	SetArtifactOperatorAppArmorUnconfined(true)

	sockets := []string{"/host/var/run/", "/host/run/containerd/", "/host/run/crio/", "/host/run/host-containerd/", "/host/run/k3s/containerd/"}
	tests := []struct {
		kind       string
		hostMounts []string
		privileged bool
		hostRoot   string
		unconfined bool
	}{
		{
			kind:       instancev1alpha1.DriverKindModernEBPF,
			hostMounts: append([]string{"/host/proc", "/host/etc", "/sys/kernel"}, sockets...),
			privileged: true, hostRoot: "/host", unconfined: true,
		},
		{
			kind:       instancev1alpha1.DriverKindKmod,
			hostMounts: append([]string{"/host/proc", "/host/etc", "/host/dev", "/sys/module"}, sockets...),
			privileged: true, hostRoot: "/host", unconfined: true,
		},
		{kind: instancev1alpha1.DriverKindNoDriver},
	}
	for _, version := range []string{"0.44.1", "0.45.2"} {
		for _, tt := range tests {
			t.Run(version+"/"+tt.kind, func(t *testing.T) {
				base := FalcoDefaultsFor(version)
				before, err := yaml.Marshal(base)
				require.NoError(t, err)

				defs := WithDriver(base, tt.kind)

				after, err := yaml.Marshal(base)
				require.NoError(t, err)
				assert.Equal(t, string(before), string(after), "the given defaults must not be modified")

				volumes := map[string]corev1.Volume{}
				for _, v := range defs.Volumes {
					volumes[v.Name] = v
				}
				var hostMounts []string
				mounted := map[string]bool{}
				for _, m := range defs.VolumeMounts {
					require.Contains(t, volumes, m.Name, "every mount needs its volume")
					mounted[m.Name] = true
					if volumes[m.Name].HostPath != nil {
						hostMounts = append(hostMounts, m.MountPath)
						if m.Name == "proc-fs" {
							assert.True(t, m.ReadOnly)
						}
					}
				}
				assert.ElementsMatch(t, tt.hostMounts, hostMounts)
				for name := range volumes {
					assert.True(t, mounted[name], "volume %s is not mounted", name)
				}
				for _, v := range base.Volumes {
					if v.HostPath == nil {
						assert.Contains(t, defs.Volumes, v, "volumes that are not on the host are kept")
					}
				}

				assert.Equal(t, tt.privileged, defs.SecurityContext != nil && *defs.SecurityContext.Privileged)
				assert.Contains(t, defs.EnvVars, corev1.EnvVar{Name: "HOST_ROOT", Value: tt.hostRoot})
				sidecar := defs.SidecarContainers[0].SecurityContext
				assert.Equal(t, tt.unconfined, sidecar.AppArmorProfile != nil)
				assert.Equal(t, new(int64(0)), sidecar.RunAsUser)

				for workloadType, data := range defs.ConfigMapData {
					var config struct {
						Engine struct {
							Kind string `json:"kind"`
						} `json:"engine"`
						PluginsHostinfo bool `json:"plugins_hostinfo"`
					}
					require.NoError(t, yaml.Unmarshal([]byte(data[falcoConfigMapKey]), &config))
					assert.Equal(t, tt.kind, config.Engine.Kind, workloadType)
					assert.True(t, config.PluginsHostinfo, "plugin events need it for evt.hostname")
				}
			})
		}
	}
}
