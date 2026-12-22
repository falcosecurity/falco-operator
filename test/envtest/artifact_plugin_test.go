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

package envtest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	"github.com/falcosecurity/falco-operator/controllers/artifact/plugin"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifact"
	fsfake "github.com/falcosecurity/falco-operator/internal/pkg/filesystem/fake"
	"github.com/falcosecurity/falco-operator/internal/pkg/priority"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

// The publisher writes the node's status only when the status it holds differs from what it last wrote, so a
// steady-state reconcile must leave the ArtifactNode untouched on a real API server: an unconditional write
// would bump the resourceVersion on every reconcile and wake every watcher of the object.
func TestIntegration_Plugin_SteadyStateReconcileIsQuiet(t *testing.T) {
	ctx := context.Background()
	p := create(t, ctx, &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Name: "quiet", Namespace: testutil.TestNamespace},
	})
	// The instance operator has processed the current generation.
	p.Status.ObservedGeneration = p.Generation
	require.NoError(t, k8sClient.Status().Update(ctx, p))
	artifactNode := create(t, ctx, &artifactv1alpha1.ArtifactNode{
		ObjectMeta: metav1.ObjectMeta{Name: testutil.TestNodeName, Namespace: testutil.TestNamespace},
		Spec: artifactv1alpha1.ArtifactNodeSpec{
			NodeName:  testutil.TestNodeName,
			Artifacts: []artifactv1alpha1.NodeArtifactRef{{Kind: "Plugin", Name: p.Name, UID: string(p.UID)}},
		},
	})
	n := newTestNode(t)
	r := plugin.NewPluginReconciler(k8sClient, events.NewFakeRecorder(100), n)

	_, err := r.Reconcile(ctx, testutil.Request(p.Name))
	require.NoError(t, err)
	testutil.RequirePublishedWhere(t, k8sClient, "Plugin", p.Name, func(e artifactv1alpha1.NodeArtifactStatus) bool {
		return apimeta.FindStatusCondition(e.Conditions, commonv1alpha1.ConditionProgrammed.String()) != nil
	})

	settled := &artifactv1alpha1.ArtifactNode{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(artifactNode), settled))
	for range 5 {
		_, err = r.Reconcile(ctx, testutil.Request(p.Name))
		require.NoError(t, err)
	}
	// The publisher coalesces for a moment: give it time to write, were it going to.
	require.Never(t, func() bool {
		cur := &artifactv1alpha1.ArtifactNode{}
		return k8sClient.Get(ctx, client.ObjectKeyFromObject(artifactNode), cur) != nil ||
			cur.ResourceVersion != settled.ResourceVersion
	}, 700*time.Millisecond, 50*time.Millisecond, "an unchanged status must not be written again")
}

// The reconciler wired to a real manager, through the watches registered by SetupWithManager: the Plugin, its
// assignment on the node, the ConfigMap holding its init config, a change of Falco's versions, and the removal the
// node controller asks for.
func TestIntegration_Plugin_TheWatchesDriveTheReconciler(t *testing.T) {
	ctx := context.Background() // t.Context() ends before the cleanups that use it run
	store := &artifact.LocalStore{FS: fsfake.NewMockFileSystem(), Dirs: artifact.DefaultArtifactDirs()}
	n := newTestNodeOn(t, store)
	r := plugin.NewPluginReconciler(k8sClient, events.NewFakeRecorder(100), n)
	versions := make(chan event.GenericEvent)
	testutil.StartManager(t, restConfig, k8sClient.Scheme(), func(mgr ctrl.Manager) error {
		r.Client = mgr.GetClient()
		return r.SetupWithManager(mgr, versions)
	})
	reported := func(name string) bool {
		artifactNode := &artifactv1alpha1.ArtifactNode{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testutil.TestNamespace, Name: testutil.TestNodeName}, artifactNode); err != nil {
			return false
		}
		for _, e := range artifactNode.Status.Artifacts {
			if e.Kind == "Plugin" && e.Name == name {
				return true
			}
		}
		return false
	}

	pluginsConfigPath, err := artifact.ArtifactPath(artifact.DefaultArtifactDirs(), "plugins-config", priority.MaxPriority,
		artifact.MediumInline, artifact.KindConfig)
	require.NoError(t, err)
	pluginsConfig := func() string {
		data, err := store.Read(ctx, pluginsConfigPath)
		if err != nil {
			return ""
		}
		return string(data)
	}

	p := create(t, ctx, &artifactv1alpha1.Plugin{ObjectMeta: metav1.ObjectMeta{Name: "wired", Namespace: testutil.TestNamespace}})
	p.Status.ObservedGeneration = p.Generation
	require.NoError(t, k8sClient.Status().Update(ctx, p))
	mapped := create(t, ctx, &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Name: "mapped", Namespace: testutil.TestNamespace},
		Spec: artifactv1alpha1.PluginSpec{
			OCIArtifact: &commonv1alpha1.OCIArtifact{Image: commonv1alpha1.ImageSpec{Repository: "falcosecurity/plugins/plugin/container"}},
			Config:      &artifactv1alpha1.PluginConfig{ConfigMapRef: &commonv1alpha1.ConfigMapRef{Name: "mapped-init"}},
		},
	})
	mapped.Status.ObservedGeneration = mapped.Generation
	require.NoError(t, k8sClient.Status().Update(ctx, mapped))

	// Assigned to the node: reconciled and reported.
	artifactNode := create(t, ctx, &artifactv1alpha1.ArtifactNode{
		ObjectMeta: metav1.ObjectMeta{Name: testutil.TestNodeName, Namespace: testutil.TestNamespace},
		Spec: artifactv1alpha1.ArtifactNodeSpec{
			NodeName: testutil.TestNodeName,
			Artifacts: []artifactv1alpha1.NodeArtifactRef{
				{Kind: "Plugin", Name: p.Name, UID: string(p.UID)},
				{Kind: "Plugin", Name: mapped.Name, UID: string(mapped.UID)},
			},
		},
	})
	require.Eventually(t, func() bool { return reported(p.Name) }, 15*time.Second, 50*time.Millisecond)
	testutil.RequirePublishedWhere(t, k8sClient, "Plugin", mapped.Name, func(e artifactv1alpha1.NodeArtifactStatus) bool {
		return apimeta.IsStatusConditionFalse(e.Conditions, commonv1alpha1.ConditionResolvedRefs.String())
	})

	// The ConfigMap holding the init config appears: the plugin is installed with it.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "mapped-init", Namespace: testutil.TestNamespace},
		Data:       map[string]string{commonv1alpha1.ConfigMapPluginInitConfigKey: "label_max_len: 100\n"},
	}
	require.NoError(t, k8sClient.Create(ctx, cm))
	t.Cleanup(func() { testutil.CleanupObject(t, ctx, k8sClient, cm) })
	testutil.RequirePublishedWhere(t, k8sClient, "Plugin", mapped.Name, func(e artifactv1alpha1.NodeArtifactStatus) bool {
		return apimeta.IsStatusConditionTrue(e.Conditions, commonv1alpha1.ConditionProgrammed.String())
	})
	require.Contains(t, pluginsConfig(), "label_max_len: 100")

	// The ConfigMap changes: the new init config is written.
	cm.Data[commonv1alpha1.ConfigMapPluginInitConfigKey] = "label_max_len: 200\n"
	require.NoError(t, k8sClient.Update(ctx, cm))
	require.Eventually(t, func() bool { return strings.Contains(pluginsConfig(), "label_max_len: 200") },
		15*time.Second, 50*time.Millisecond, "a change of the ConfigMap reaches the plugin configuration")

	// The OCI artifact is withdrawn while the ConfigMap is still referenced: nothing is installed, and it says so.
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(mapped), mapped))
	mapped.Spec.OCIArtifact = nil
	require.NoError(t, k8sClient.Update(ctx, mapped))
	mapped.Status.ObservedGeneration = mapped.Generation
	require.NoError(t, k8sClient.Status().Update(ctx, mapped))
	testutil.RequirePublishedWhere(t, k8sClient, "Plugin", mapped.Name, func(e artifactv1alpha1.NodeArtifactStatus) bool {
		return apimeta.IsStatusConditionFalse(e.Conditions, commonv1alpha1.ConditionProgrammed.String()) &&
			apimeta.FindStatusCondition(e.Conditions, commonv1alpha1.ConditionResolvedRefs.String()) == nil
	})
	require.NotContains(t, pluginsConfig(), "label_max_len")

	// Falco's versions changed: what the node assigns is reconciled again.
	select {
	case versions <- event.GenericEvent{Object: p}:
	case <-time.After(15 * time.Second):
		t.Fatal("the reconciler does not consume the versions channel")
	}

	// The node controller asks for the removal of what the node holds for an artifact nothing lists.
	orphan := artifact.Ref{Kind: artifact.KindPlugin, Name: "orphan"}
	orphanPlugin := &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Namespace: testutil.TestNamespace, Name: orphan.Name, UID: "orphan-uid"},
		Spec:       artifactv1alpha1.PluginSpec{OCIArtifact: &commonv1alpha1.OCIArtifact{}},
	}
	require.NoError(t, n.ApplyArtifact(ctx, orphanPlugin, &artifactv1alpha1.NodeArtifactStatus{}))
	require.NotEmpty(t, n.GetInstalled(orphan))
	require.NoError(t, n.RequestRemoval(ctx, orphan))
	require.Eventually(t, func() bool { return len(n.GetInstalled(orphan)) == 0 }, 15*time.Second, 50*time.Millisecond,
		"the removal asked for reaches the reconciler")

	// The ArtifactNode stops listing the Plugin: its entry is withdrawn.
	latest := &artifactv1alpha1.ArtifactNode{}
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(artifactNode), latest))
	latest.Spec.Artifacts = nil
	require.NoError(t, k8sClient.Update(ctx, latest))
	require.Eventually(t, func() bool { return !reported(p.Name) && !reported(mapped.Name) }, 15*time.Second, 50*time.Millisecond,
		"what the ArtifactNode stops listing is withdrawn")
}

// The API server rejects a Plugin that sets both sources of its init config, whatever the type of the inline one.
func TestIntegration_Plugin_InitConfigSourcesAreExclusive(t *testing.T) {
	ref := &commonv1alpha1.ConfigMapRef{Name: "init"}
	tests := []struct {
		name    string
		config  *artifactv1alpha1.PluginConfig
		wantErr bool
	}{
		{name: "neither", config: &artifactv1alpha1.PluginConfig{Name: "p"}},
		{name: "inline object", config: &artifactv1alpha1.PluginConfig{InitConfig: &apiextensionsv1.JSON{Raw: []byte(`{"a":1}`)}}},
		{name: "inline string", config: &artifactv1alpha1.PluginConfig{InitConfig: &apiextensionsv1.JSON{Raw: []byte(`"a"`)}}},
		{name: "ConfigMap", config: &artifactv1alpha1.PluginConfig{ConfigMapRef: ref}},
		{
			name:    "inline object and ConfigMap",
			config:  &artifactv1alpha1.PluginConfig{InitConfig: &apiextensionsv1.JSON{Raw: []byte(`{"a":1}`)}, ConfigMapRef: ref},
			wantErr: true,
		},
		{
			name:    "inline string and ConfigMap",
			config:  &artifactv1alpha1.PluginConfig{InitConfig: &apiextensionsv1.JSON{Raw: []byte(`"a"`)}, ConfigMapRef: ref},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := k8sClient.Create(t.Context(), &artifactv1alpha1.Plugin{
				ObjectMeta: metav1.ObjectMeta{Name: "init-config-sources", Namespace: testutil.TestNamespace},
				Spec:       artifactv1alpha1.PluginSpec{Config: tt.config},
			}, client.DryRunAll)
			if tt.wantErr {
				require.ErrorContains(t, err, "initConfig and configMapRef are mutually exclusive")
				return
			}
			require.NoError(t, err)
		})
	}
}

// An error too long for a condition is cut, so that the API server still accepts the status, which every artifact of the
// node shares.
func TestIntegration_Plugin_ALongErrorDoesNotBlockTheNodeStatus(t *testing.T) {
	ctx := context.Background() // t.Context() ends before the cleanups that use it run
	const name = "long-error"
	n := newTestNode(t)
	create(t, ctx, &artifactv1alpha1.ArtifactNode{
		ObjectMeta: metav1.ObjectMeta{Name: testutil.TestNodeName, Namespace: testutil.TestNamespace},
		Spec:       artifactv1alpha1.ArtifactNodeSpec{NodeName: testutil.TestNodeName},
	})
	// The error names the duplicate key. Only an explicit key ("? ") can be this long.
	entry := "? " + strings.Repeat("k", 40000) + "\n: 1\n"
	create(t, ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testutil.TestNamespace},
		Data:       map[string]string{commonv1alpha1.ConfigMapPluginInitConfigKey: entry + entry},
	})
	p := &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testutil.TestNamespace, UID: "long-error-uid"},
		Spec: artifactv1alpha1.PluginSpec{
			OCIArtifact: &commonv1alpha1.OCIArtifact{},
			Config:      &artifactv1alpha1.PluginConfig{ConfigMapRef: &commonv1alpha1.ConfigMapRef{Name: name}},
		},
	}
	status := &artifactv1alpha1.NodeArtifactStatus{}

	require.ErrorContains(t, n.ApplyArtifact(ctx, p, status), "duplicate key")
	n.PublishStatus(artifact.KindPlugin, p, status)

	testutil.RequirePublishedWhere(t, k8sClient, "Plugin", p.Name, func(e artifactv1alpha1.NodeArtifactStatus) bool {
		return apimeta.IsStatusConditionFalse(e.Conditions, commonv1alpha1.ConditionConfigProgrammed.String())
	})
}
