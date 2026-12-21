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
)

func TestFalcoSupportsReloadControl(t *testing.T) {
	tests := map[string]bool{
		"0.45.0":        true,
		"0.45.2":        true,
		"0.45.2-debian": true,
		"v0.46.0":       true,
		"1.0.0":         true,
		"latest":        true,
		"0.45.0-debian": true,
		"0.44.1":        false,
		"0.44.1-debian": false,
		"master":        false,
		"my-build":      false,
		"":              false,
	}
	for version, want := range tests {
		assert.Equal(t, want, FalcoSupportsReloadControl(version), "version %q", version)
	}
}

func TestFalcoDefaultsFor(t *testing.T) {
	assert.Same(t, FalcoDefaults, FalcoDefaultsFor("0.44.1"), "an earlier Falco keeps the defaults as they are")

	shared := func() []any {
		return []any{
			len(FalcoDefaults.Volumes), len(FalcoDefaults.VolumeMounts), len(FalcoDefaults.InitContainers),
			len(FalcoDefaults.SidecarContainers[0].Env), len(FalcoDefaults.SidecarContainers[0].VolumeMounts),
			FalcoDefaults.ShareProcessNamespace, FalcoDefaults.ConfigMapData[ResourceTypeDaemonSet][falcoConfigMapKey],
		}
	}
	before := shared()
	defs := FalcoDefaultsFor("0.45.0")
	assert.Equal(t, before, shared(), "the shared defaults must not be modified")

	assert.Nil(t, defs.ShareProcessNamespace)
	assert.Contains(t, defs.Volumes, corev1.Volume{
		Name: reloadControlVolumeName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	})
	mount := corev1.VolumeMount{Name: reloadControlVolumeName, MountPath: reloadControlDir}
	assert.Contains(t, defs.VolumeMounts, mount)
	sidecar := defs.SidecarContainers[0]
	assert.Contains(t, sidecar.VolumeMounts, corev1.VolumeMount{Name: reloadControlVolumeName, MountPath: reloadControlDir, ReadOnly: true})
	assert.Contains(t, sidecar.Env, corev1.EnvVar{Name: "FALCO_RELOAD_SOCKET", Value: reloadControlSocket})

	require.Len(t, defs.InitContainers, 1)
	init := defs.InitContainers[0]
	assert.Equal(t, reloadControlInitContainerName, init.Name)
	assert.Equal(t, sidecar.ImageName, init.ImageName)
	assert.Equal(t, sidecar.ImageTag, init.ImageTag)
	assert.Equal(t, []string{"--prepare-reload-socket-dir=" + reloadControlDir}, init.Args)
	assert.Equal(t, []corev1.VolumeMount{mount}, init.VolumeMounts)
	require.NotNil(t, init.SecurityContext, "the init container must run as root to restrict the directory")
	assert.Equal(t, new(int64(0)), init.SecurityContext.RunAsUser)

	for kind, data := range defs.ConfigMapData {
		t.Run(kind, func(t *testing.T) {
			var config struct {
				ReloadControl struct {
					Enabled bool   `json:"enabled"`
					Socket  string `json:"socket"`
				} `json:"reload_control"`
				Webserver map[string]any `json:"webserver"`
			}
			require.NoError(t, yaml.UnmarshalStrict([]byte(data[falcoConfigMapKey]), new(map[string]any)),
				"the configuration must stay valid YAML without duplicate keys")
			require.NoError(t, yaml.Unmarshal([]byte(data[falcoConfigMapKey]), &config))
			assert.True(t, config.ReloadControl.Enabled)
			assert.Equal(t, reloadControlSocket, config.ReloadControl.Socket)
			assert.NotEmpty(t, config.Webserver, "the default configuration must be kept")
		})
	}
}
