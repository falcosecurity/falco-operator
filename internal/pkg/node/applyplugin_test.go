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

package node

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifact"
	compatfake "github.com/falcosecurity/falco-operator/internal/pkg/compat/fake"
	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
	fsfake "github.com/falcosecurity/falco-operator/internal/pkg/filesystem/fake"
	"github.com/falcosecurity/falco-operator/internal/testutil"
	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

func TestNode_ApplyPlugin_ProtectsInstalledOwnership(t *testing.T) {
	const (
		configCollision = "config name collision"
		recreatedOwner  = "recreated owner"
		blockedRename   = "blocked rename"
	)
	for _, scenario := range []string{configCollision, recreatedOwner, blockedRename} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fs := fsfake.NewMockFileSystem()
			store := &artifact.LocalStore{FS: fs, Dirs: artifact.DefaultArtifactDirs()}
			m := newTestNodeOver(store, compatfake.NewMockVersionsFetcher(nil))
			plugin := testPlugin("plugin-cr")
			plugin.Namespace, plugin.UID = "ns", "original-uid"
			plugin.Spec.Config = &artifactv1alpha1.PluginConfig{Name: "container"}
			require.NoError(t, apply(t, m, withBinary(plugin, "installed binary")))
			binary := m.FindInstalled(artifact.RefOf(artifact.KindPlugin, plugin), artifact.MediumOCI)
			require.NotNil(t, binary)
			config := pluginsConfigFileOf(m)
			require.NotNil(t, config)
			candidate := plugin.DeepCopy()
			switch scenario {
			case configCollision:
				candidate.Name, candidate.UID = "another-cr", "another-uid"
			case recreatedOwner:
				candidate.UID = "replacement-uid"
				candidate.Spec.Config.Name = "replacement-name"
			case blockedRename:
				candidate.Spec.Config.Name = "renamed"
				m.OnFalcoVersionsObserved(compatfake.NewMockVersionsFetcherWithPlugins(map[string]string{"container": "1.0.0"}).Result)
				installTestRulesfile(t, m, artifact.Ref{Kind: artifact.KindRulesfile, Name: "rules"},
					[]commonv1alpha1.ArtifactMetaDependency{{Name: "container", Version: "1.0.0"}})
			}
			before, err := store.Read(ctx, config.Path)
			require.NoError(t, err)
			files := maps.Clone(fs.Files)

			err = apply(t, m, withBinary(candidate, "candidate binary"))

			require.Error(t, err)
			if scenario == blockedRename {
				var blocked *BlockedError
				require.ErrorAs(t, err, &blocked)
			}
			if scenario != recreatedOwner && scenario != blockedRename {
				assert.Nil(t, m.FindInstalled(artifact.RefOf(artifact.KindPlugin, candidate), artifact.MediumOCI))
			}
			_, _, err = m.AddPluginConfig(ctx, candidate)
			require.Error(t, err, "the aggregate must reject the same ownership conflict")
			if scenario != blockedRename {
				require.NoError(t, m.RemovePluginConfig(ctx, candidate), "a different owner cannot remove the installed entry")
			}
			assert.Equal(t, files, fs.Files, "rejected ownership must not change a binary or config, nor leave the download behind")
			after, err := store.Read(ctx, config.Path)
			require.NoError(t, err)
			assert.Equal(t, before, after)
			for _, file := range []*artifact.File{binary, config} {
				intact, verifyErr := m.Verify(ctx, file)
				require.NoError(t, verifyErr)
				assert.True(t, intact, "installed bytes must survive the rejected update")
			}
			if scenario == configCollision {
				require.NoError(t, m.RemovePluginConfig(ctx, plugin))
				require.NoError(t, apply(t, m, withBinary(candidate, "candidate binary")),
					"an explicitly removed config name is not reserved forever")
			}
		})
	}
}

func TestNode_ReportPluginCompatibility_CompareError(t *testing.T) {
	tests := []struct {
		name        string
		meta        *commonv1alpha1.ArtifactMeta
		falcoCaps   map[string]string
		wantMessage string
	}{
		{
			name: "uncomparable capability version",
			meta: &commonv1alpha1.ArtifactMeta{
				Requirements: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version_semver", Version: "0.57.0"}},
			},
			falcoCaps:   map[string]string{"engine_version_semver": "not-a-version"},
			wantMessage: "Unable to compare engine_version_semver versions",
		},
		{
			name: "uncomparable plugin dependency version",
			meta: &commonv1alpha1.ArtifactMeta{
				Dependencies: []commonv1alpha1.ArtifactMetaDependency{{Name: "container", Version: "0.4.0"}},
			},
			falcoCaps:   map[string]string{"container": "not-a-version"},
			wantMessage: "Unable to compare plugin versions",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := newJudgeTestNode(t, false)
			n.OnFalcoVersionsObserved(compatfake.NewMockVersionsFetcher(tt.falcoCaps).Result)
			plugin := testPlugin("plugin-cr")
			plugin.Spec.OCIArtifact = &commonv1alpha1.OCIArtifact{
				Image: commonv1alpha1.ImageSpec{Repository: "repo/plugin", Tag: "latest"},
			}
			plugin.Status.ArtifactMeta = tt.meta
			status := &artifactv1alpha1.NodeArtifactStatus{}

			skip, err := n.reportPluginCompatibility(t.Context(), plugin, status)

			require.Error(t, err)
			assert.False(t, skip, "a compare fault is retried, not treated as a blocked install")
			cond := apimeta.FindStatusCondition(status.Conditions, commonv1alpha1.ConditionDependenciesSatisfied.String())
			require.NotNil(t, cond)
			assert.Equal(t, metav1.ConditionUnknown, cond.Status)
			assert.Equal(t, artifact.ReasonDependenciesUnknown, cond.Reason)
			assert.Contains(t, cond.Message, tt.wantMessage)
		})
	}
}

// A node that enforces requirements does not install an artifact whose metadata declares none: it cannot tell
// whether Falco provides what the artifact needs. An update of something already installed is rejected, and
// says so.
func TestReportCompatibility_EnforcingRefusesMetadataThatDeclaresNoRequirements(t *testing.T) {
	silent := &commonv1alpha1.ArtifactMeta{Digest: "sha256:abc"}
	report := map[string]func(*Node, *artifactv1alpha1.NodeArtifactStatus) (artifact.Ref, func() (bool, error)){
		"Plugin": func(n *Node, status *artifactv1alpha1.NodeArtifactStatus) (artifact.Ref, func() (bool, error)) {
			plugin := withBinary(testPlugin("pl"), "binary")
			plugin.Status.ArtifactMeta = silent
			return artifact.RefOf(artifact.KindPlugin, plugin), func() (bool, error) {
				return n.reportPluginCompatibility(t.Context(), plugin, status)
			}
		},
		"Rulesfile": func(n *Node, status *artifactv1alpha1.NodeArtifactStatus) (artifact.Ref, func() (bool, error)) {
			rulesfile := &artifactv1alpha1.Rulesfile{
				ObjectMeta: metav1.ObjectMeta{Name: judgeTestRulesfileName},
				Spec:       artifactv1alpha1.RulesfileSpec{OCIArtifact: &commonv1alpha1.OCIArtifact{}},
			}
			return artifact.RefOf(artifact.KindRulesfile, rulesfile), func() (bool, error) {
				sources := &artifact.RulesfileSources{OCIArtifact: rulesfile.Spec.OCIArtifact}
				return n.reportRulesfileCompatibility(t.Context(), rulesfile, status, sources, silent)
			}
		},
	}
	for kind, prepare := range report {
		for _, installed := range []bool{false, true} {
			t.Run(kind+", already installed: "+strconv.FormatBool(installed), func(t *testing.T) {
				n := newJudgeTestNode(t, true)
				status := &artifactv1alpha1.NodeArtifactStatus{}
				key, run := prepare(n, status)
				wantReason, wantMessage := artifact.ReasonDependenciesUnknown, artifact.MessageRequirementsUndeclared
				if installed {
					n.SeedInstalled(key, []artifactv1alpha1.InstalledArtifact{{Path: "/installed", Medium: string(artifact.MediumOCI)}})
					wantReason = artifact.ReasonDependenciesNotSatisfiedUpdateRejected
					wantMessage += artifact.MessageSuffixUpdateRejected
				}

				blocked, err := run()

				require.NoError(t, err)
				assert.True(t, blocked)
				cond := apimeta.FindStatusCondition(status.Conditions, commonv1alpha1.ConditionDependenciesSatisfied.String())
				require.NotNil(t, cond)
				assert.Equal(t, metav1.ConditionUnknown, cond.Status)
				assert.Equal(t, wantReason, cond.Reason)
				assert.Equal(t, wantMessage, cond.Message)
			})
		}
	}
}

// pluginWithInitConfigFrom is an installable Plugin whose init config is read from the ConfigMap named configMap.
func pluginWithInitConfigFrom(name, configMap string) *artifactv1alpha1.Plugin {
	plugin := testPlugin(name)
	plugin.Namespace, plugin.UID = testutil.TestNamespace, types.UID(name+"-uid")
	plugin.Spec.Config = &artifactv1alpha1.PluginConfig{ConfigMapRef: &commonv1alpha1.ConfigMapRef{Name: configMap}}
	return withBinary(plugin, "binary")
}

// initConfigMap is the ConfigMap a Plugin's spec.config.configMapRef names, holding data under the init config key.
func initConfigMap(name, data string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: testutil.TestNamespace, Name: name},
		Data:       map[string]string{commonv1alpha1.ConfigMapPluginInitConfigKey: data},
	}
}

func TestNode_ApplyPlugin_InitConfigFromConfigMap(t *testing.T) {
	ctx := t.Context()
	store := &artifact.LocalStore{FS: fsfake.NewMockFileSystem(), Dirs: artifact.DefaultArtifactDirs()}
	configMap := initConfigMap("container-init", "label_max_len: 100\nengines:\n  containerd:\n    enabled: true\n")
	m := newTestNodeOver(store, compatfake.NewMockVersionsFetcher(nil), configMap)
	plugin := pluginWithInitConfigFrom("container", configMap.Name)
	status := &artifactv1alpha1.NodeArtifactStatus{}

	require.NoError(t, m.ApplyArtifact(ctx, plugin, status))

	testutil.RequireCondition(t, status.Conditions, commonv1alpha1.ConditionResolvedRefs.String(),
		metav1.ConditionTrue, artifact.ReasonReferenceResolved)
	testutil.RequireCondition(t, status.Conditions, commonv1alpha1.ConditionConfigProgrammed.String(),
		metav1.ConditionTrue, artifact.ReasonConfigProgrammed)
	entry := findPluginConfig(m.pluginsConfig.Configs, "container")
	require.NotNil(t, entry)
	require.NotNil(t, entry.InitConfig)
	assert.JSONEq(t, `{"label_max_len":100,"engines":{"containerd":{"enabled":true}}}`, string(entry.InitConfig.Raw))
	data, err := store.Read(ctx, pluginsConfigFileOf(m).Path)
	require.NoError(t, err)
	assert.Contains(t, string(data), "init_config:")
	assert.Contains(t, string(data), "label_max_len: 100")
	require.NotNil(t, plugin.Spec.Config.ConfigMapRef, "the caller's Plugin must not be changed")
	assert.Nil(t, plugin.Spec.Config.InitConfig, "the caller's Plugin must not be changed")

	// The ConfigMap changes: the next apply writes its new content.
	configMap.Data[commonv1alpha1.ConfigMapPluginInitConfigKey] = "label_max_len: 200\n"
	require.NoError(t, m.cl.Update(ctx, configMap))
	require.NoError(t, m.ApplyArtifact(ctx, plugin, status))
	entry = findPluginConfig(m.pluginsConfig.Configs, "container")
	require.NotNil(t, entry)
	require.NotNil(t, entry.InitConfig)
	assert.JSONEq(t, `{"label_max_len":200}`, string(entry.InitConfig.Raw))

	// The key is emptied: the entry no longer carries an init config.
	configMap.Data[commonv1alpha1.ConfigMapPluginInitConfigKey] = ""
	require.NoError(t, m.cl.Update(ctx, configMap))
	require.NoError(t, m.ApplyArtifact(ctx, plugin, status))
	entry = findPluginConfig(m.pluginsConfig.Configs, "container")
	require.NotNil(t, entry)
	assert.Nil(t, entry.InitConfig)
}

func TestNode_ApplyPlugin_InitConfigFromConfigMapFailures(t *testing.T) {
	tests := []struct {
		name      string
		configMap *corev1.ConfigMap
		// wantResolvedRefs is the ResolvedRefs status the apply leaves.
		wantResolvedRefs metav1.ConditionStatus
		// wantConfigProgrammedMessage, when set, is a part of the message of ConfigProgrammed=False.
		wantConfigProgrammedMessage string
	}{
		{
			name:             "missing ConfigMap",
			wantResolvedRefs: metav1.ConditionFalse,
		},
		{
			name: "ConfigMap without the init config key",
			configMap: &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: testutil.TestNamespace, Name: "container-init"},
				Data:       map[string]string{commonv1alpha1.ConfigMapConfigKey: "label_max_len: 100\n"},
			},
			wantResolvedRefs:            metav1.ConditionTrue,
			wantConfigProgrammedMessage: `missing expected key "initConfig.yaml"`,
		},
		{
			name:                        "init config that is not YAML",
			configMap:                   initConfigMap("container-init", "label_max_len: [100\n"),
			wantResolvedRefs:            metav1.ConditionTrue,
			wantConfigProgrammedMessage: `parse key "initConfig.yaml"`,
		},
		{
			name:                        "init config of more than one document",
			configMap:                   initConfigMap("container-init", "label_max_len: 100\n---\nwith_size: false\n"),
			wantResolvedRefs:            metav1.ConditionTrue,
			wantConfigProgrammedMessage: "more than one YAML document",
		},
		{
			name:                        "init config with a duplicate key",
			configMap:                   initConfigMap("container-init", "label_max_len: 100\nlabel_max_len: 200\n"),
			wantResolvedRefs:            metav1.ConditionTrue,
			wantConfigProgrammedMessage: `line 2: duplicate key "label_max_len"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs []client.Object
			if tt.configMap != nil {
				objs = append(objs, tt.configMap)
			}
			m := newTestNodeOver(&artifact.LocalStore{FS: fsfake.NewMockFileSystem(), Dirs: artifact.DefaultArtifactDirs()},
				compatfake.NewMockVersionsFetcher(nil), objs...)
			status := &artifactv1alpha1.NodeArtifactStatus{}
			plugin := pluginWithInitConfigFrom("container", "container-init")

			err := m.ApplyArtifact(t.Context(), plugin, status)

			require.Error(t, err)
			resolvedRefs := apimeta.FindStatusCondition(status.Conditions, commonv1alpha1.ConditionResolvedRefs.String())
			require.NotNil(t, resolvedRefs)
			assert.Equal(t, tt.wantResolvedRefs, resolvedRefs.Status)
			if tt.wantConfigProgrammedMessage != "" {
				configProgrammed := apimeta.FindStatusCondition(status.Conditions, commonv1alpha1.ConditionConfigProgrammed.String())
				require.NotNil(t, configProgrammed)
				assert.Equal(t, metav1.ConditionFalse, configProgrammed.Status)
				assert.Equal(t, artifact.ReasonConfigProgramFailed, configProgrammed.Reason)
				assert.Contains(t, configProgrammed.Message, tt.wantConfigProgrammedMessage)
			}
			assert.Nil(t, findPluginConfig(m.pluginsConfig.Configs, "container"),
				"no entry is written without the init config the Plugin asks for")
			assert.Empty(t, m.GetInstalled(artifact.RefOf(artifact.KindPlugin, plugin)), "no binary is written either")
		})
	}
}

// installWithInitConfigFrom installs a Plugin whose init config is read from configMap, and returns what a later
// apply of it starts from.
func installWithInitConfigFrom(t *testing.T, configMap *corev1.ConfigMap) (
	*Node, *artifact.LocalStore, *artifactv1alpha1.Plugin, *artifactv1alpha1.NodeArtifactStatus,
) {
	t.Helper()
	store := &artifact.LocalStore{FS: fsfake.NewMockFileSystem(), Dirs: artifact.DefaultArtifactDirs()}
	m := newTestNodeOver(store, compatfake.NewMockVersionsFetcher(nil), configMap)
	plugin := pluginWithInitConfigFrom("container", configMap.Name)
	plugin.Generation = 1
	status := &artifactv1alpha1.NodeArtifactStatus{}
	require.NoError(t, m.ApplyArtifact(t.Context(), plugin, status))
	return m, store, plugin, status
}

// A Plugin update whose ConfigMap cannot be used changes nothing on the node: neither the binary nor the entry.
func TestNode_ApplyPlugin_UnusableConfigMapKeepsTheInstalledPlugin(t *testing.T) {
	wrongKey := initConfigMap("updated", "")
	wrongKey.Data = map[string]string{commonv1alpha1.ConfigMapConfigKey: "label_max_len: 200\n"}
	tests := []struct {
		name string
		// updated is the ConfigMap the update references; nil when it does not exist.
		updated       *corev1.ConfigMap
		wantCondition commonv1alpha1.ConditionType
		wantReason    string
	}{
		{
			name:          "missing ConfigMap",
			wantCondition: commonv1alpha1.ConditionResolvedRefs, wantReason: artifact.ReasonReferenceResolutionFailed,
		},
		{
			name: "missing key", updated: wrongKey,
			wantCondition: commonv1alpha1.ConditionConfigProgrammed, wantReason: artifact.ReasonConfigProgramFailed,
		},
		{
			name: "invalid YAML", updated: initConfigMap("updated", "label_max_len: [200\n"),
			wantCondition: commonv1alpha1.ConditionConfigProgrammed, wantReason: artifact.ReasonConfigProgramFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			m, store, plugin, status := installWithInitConfigFrom(t, initConfigMap("container-init", "label_max_len: 100\n"))
			before, err := store.Read(ctx, pluginsConfigFileOf(m).Path)
			require.NoError(t, err)
			if tt.updated != nil {
				require.NoError(t, m.cl.Create(ctx, tt.updated.DeepCopy()))
			}
			plugin = withBinary(plugin, "new-binary")
			plugin.Generation = 2
			plugin.Spec.Config.ConfigMapRef.Name = "updated"

			require.Error(t, m.ApplyArtifact(ctx, plugin, status))

			testutil.RequireCondition(t, status.Conditions, tt.wantCondition.String(), metav1.ConditionFalse, tt.wantReason)
			installed := m.FindInstalled(artifact.RefOf(artifact.KindPlugin, plugin), artifact.MediumOCI)
			require.NotNil(t, installed)
			binary, err := store.Read(ctx, installed.Path)
			require.NoError(t, err)
			assert.Equal(t, "binary", string(binary), "the new binary is not installed without its init config")
			after, err := store.Read(ctx, pluginsConfigFileOf(m).Path)
			require.NoError(t, err)
			assert.Equal(t, string(before), string(after))
		})
	}
}

// A Plugin whose OCI artifact is withdrawn needs no init config: it is removed whether or not its ConfigMap exists,
// and no condition is left that would report it programmed.
func TestNode_ApplyPlugin_WithdrawnOCIArtifactIgnoresTheConfigMap(t *testing.T) {
	for _, exists := range []bool{true, false} {
		t.Run(map[bool]string{true: "existing ConfigMap", false: "missing ConfigMap"}[exists], func(t *testing.T) {
			configMap := initConfigMap("container-init", "label_max_len: 100\n")
			m, _, plugin, status := installWithInitConfigFrom(t, configMap)
			if !exists {
				require.NoError(t, m.cl.Delete(t.Context(), configMap))
			}
			plugin.Generation = 2
			plugin.Spec.OCIArtifact = nil

			require.NoError(t, m.ApplyArtifact(t.Context(), plugin, status))

			assert.Empty(t, status.Conditions)
			assert.Empty(t, m.GetInstalled(artifact.RefOf(artifact.KindPlugin, plugin)))
			assert.Nil(t, findPluginConfig(m.pluginsConfig.Configs, "container"))
			assert.NotContains(t, m.pluginsConfig.LoadPlugins, "container")
		})
	}
}

// Changing where the init config comes from replaces it, and drops ResolvedRefs once nothing is referenced.
func TestNode_ApplyPlugin_ChangesTheInitConfigSource(t *testing.T) {
	ctx := t.Context()
	m, _, plugin, status := installWithInitConfigFrom(t, initConfigMap("container-init", "label_max_len: 100\n"))
	require.NoError(t, m.cl.Create(ctx, initConfigMap("other-init", "label_max_len: 200\n")))

	plugin.Spec.Config.ConfigMapRef.Name = "other-init"
	require.NoError(t, m.ApplyArtifact(ctx, plugin, status))
	entry := findPluginConfig(m.pluginsConfig.Configs, "container")
	require.NotNil(t, entry)
	require.NotNil(t, entry.InitConfig)
	assert.JSONEq(t, `{"label_max_len":200}`, string(entry.InitConfig.Raw))

	plugin.Spec.Config.ConfigMapRef = nil
	require.NoError(t, m.ApplyArtifact(ctx, plugin, status))
	entry = findPluginConfig(m.pluginsConfig.Configs, "container")
	require.NotNil(t, entry)
	assert.Nil(t, entry.InitConfig)
	assert.Nil(t, apimeta.FindStatusCondition(status.Conditions, commonv1alpha1.ConditionResolvedRefs.String()))
	testutil.RequireCondition(t, status.Conditions, commonv1alpha1.ConditionConfigProgrammed.String(),
		metav1.ConditionTrue, artifact.ReasonConfigProgrammed)
}

// newDownloadingNode is a node that downloads from srv to directories of its own on disk, and stores
// through what wrap makes of its store.
func newDownloadingNode(t *testing.T, srv *httptest.Server, wrap func(artifact.ArtifactStore) artifact.ArtifactStore) (*Node, artifact.ArtifactDirs) {
	t.Helper()
	root := t.TempDir()
	dirs := artifact.ArtifactDirs{Plugin: filepath.Join(root, "plugins"), Rulesfile: filepath.Join(root, "rules"), Config: filepath.Join(root, "config")}
	fsys := filesystem.NewOSFileSystem()
	n := newTestNodeOver(wrap(&artifact.LocalStore{FS: fsys, Dirs: dirs}), compatfake.NewMockVersionsFetcher(nil))
	n.fetcher = &artifact.Fetcher{K8sClient: n.cl, ServerURL: srv.URL, HTTPClient: srv.Client(), FS: fsys, Dirs: dirs}
	return n, dirs
}

// A plugin is downloaded to a file that is moved into place, which gives it the mode of its kind.
// The node leaves no download behind, whether it installed it or found it installed already.
func TestNode_ApplyPlugin_DownloadsToAFileItDoesNotLeaveBehind(t *testing.T) {
	testio.Umask(t, 0o022)
	downloads := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downloads++
		w.Header().Set(artifact.ArtifactDigestHeader, r.URL.Query().Get("digest"))
		_, _ = io.WriteString(w, "plugin binary")
	}))
	t.Cleanup(srv.Close)
	n, dirs := newDownloadingNode(t, srv, func(store artifact.ArtifactStore) artifact.ArtifactStore { return store })
	plugin := withBinary(testPlugin("plugin-cr"), "sha256:"+strings.Repeat("a", 64))

	for attempt, state := range []string{"installed", "found installed"} {
		require.NoError(t, apply(t, n, plugin), state)

		require.Equal(t, attempt+1, downloads, state)
		installed := n.FindInstalled(artifact.RefOf(artifact.KindPlugin, plugin), artifact.MediumOCI)
		require.NotNil(t, installed, state)
		info, err := os.Stat(installed.Path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), state)
		content, err := os.ReadFile(installed.Path)
		require.NoError(t, err)
		assert.Equal(t, "plugin binary", string(content), state)
		left, err := os.ReadDir(filepath.Dir(artifact.StagingPattern(dirs.Plugin)))
		require.NoError(t, err)
		assert.Empty(t, left, state)
	}
	assert.NoDirExists(t, filepath.Dir(artifact.StagingPattern(dirs.Rulesfile)), "a plugin is not downloaded next to the rulesfiles")
}

// refusingStore refuses to store anything, and does not touch what it was given.
type refusingStore struct{ artifact.ArtifactStore }

func (refusingStore) Store(context.Context, *artifact.File, string, int32, artifact.Kind, artifact.Medium,
	artifact.FetchResult) (artifact.StoreAction, *artifact.File, error) {
	return artifact.StoreActionNone, nil, errors.New("refused")
}

// The download is the node's to discard, whatever the store made of it.
func TestNode_ApplyPlugin_DiscardsADownloadThatWasNotStored(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(artifact.ArtifactDigestHeader, r.URL.Query().Get("digest"))
		_, _ = io.WriteString(w, "plugin binary")
	}))
	t.Cleanup(srv.Close)
	n, dirs := newDownloadingNode(t, srv, func(store artifact.ArtifactStore) artifact.ArtifactStore { return refusingStore{store} })

	err := apply(t, n, withBinary(testPlugin("plugin-cr"), "sha256:"+strings.Repeat("a", 64)))

	require.ErrorContains(t, err, "refused")
	left, err := os.ReadDir(filepath.Dir(artifact.StagingPattern(dirs.Plugin)))
	require.NoError(t, err)
	assert.Empty(t, left)
}

// countingOCIFetcher counts the downloads of the fetcher it wraps.
type countingOCIFetcher struct {
	artifact.ArtifactFetcher
	calls *int
}

func (f countingOCIFetcher) FetchOCI(ctx context.Context, ns, name string, kind artifact.Kind, digest string) (artifact.FetchResult, error) {
	*f.calls++
	return f.ArtifactFetcher.FetchOCI(ctx, ns, name, kind, digest)
}

// What was installed is recorded with the revision it was fetched for, so it is not fetched again.
func TestNode_ApplyPlugin_DoesNotDownloadAgainWhatItInstalledForTheSameSpec(t *testing.T) {
	n := newTestNodeOver(&artifact.LocalStore{FS: filesystem.NewOSFileSystem(), Dirs: artifact.ArtifactDirs{
		Plugin: t.TempDir(), Rulesfile: t.TempDir(), Config: t.TempDir(),
	}}, compatfake.NewMockVersionsFetcher(nil))
	calls := 0
	n.fetcher = countingOCIFetcher{ArtifactFetcher: n.fetcher, calls: &calls}
	plugin := withBinary(testPlugin("plugin-cr"), "binary")
	plugin.Status.ArtifactMeta.SpecHash = "spec-v1"

	require.NoError(t, apply(t, n, plugin))
	require.NoError(t, apply(t, n, plugin))

	assert.Equal(t, 1, calls)
	installed := n.FindInstalled(artifact.RefOf(artifact.KindPlugin, plugin), artifact.MediumOCI)
	require.NotNil(t, installed)
	assert.Equal(t, "spec-v1", installed.SpecHash)
}
