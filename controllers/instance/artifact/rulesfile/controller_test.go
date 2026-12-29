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

package rulesfile

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"oras.land/oras-go/v2/registry/remote/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	controllerconfig "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/controllers/instance/artifact/shared"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifact"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
	cachefake "github.com/falcosecurity/falco-operator/internal/pkg/artifactcache/fake"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactserver"
	"github.com/falcosecurity/falco-operator/internal/pkg/controllerhelper"
	"github.com/falcosecurity/falco-operator/internal/pkg/index"
	"github.com/falcosecurity/falco-operator/internal/pkg/oci/puller"
	pullerfake "github.com/falcosecurity/falco-operator/internal/pkg/oci/puller/fake"
	"github.com/falcosecurity/falco-operator/internal/testutil"
	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

const (
	testStatusSubresource   = "status"
	testRulesfileName       = "test-rulesfile"
	testRulesfileDigest     = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testNextRulesfileDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testRulesfileRepository = "test/rulesfile"
	testEngine22Rules       = "- required_engine_version: 22"
)

func testOCIArtifact() *commonv1alpha1.OCIArtifact {
	return &commonv1alpha1.OCIArtifact{
		Image: commonv1alpha1.ImageSpec{Repository: "test/rulesfile", Tag: "latest"},
	}
}

func newTestNode() *corev1.Node {
	return &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: testutil.TestNodeName}}
}

func newTestRulesfile(opts ...func(*artifactv1alpha1.Rulesfile)) *artifactv1alpha1.Rulesfile {
	rf := &artifactv1alpha1.Rulesfile{
		ObjectMeta: metav1.ObjectMeta{Name: testRulesfileName, Namespace: testutil.TestNamespace},
	}
	for _, o := range opts {
		o(rf)
	}
	return rf
}

func withRulesfileOCI() func(*artifactv1alpha1.Rulesfile) {
	return func(rf *artifactv1alpha1.Rulesfile) {
		rf.Spec.OCIArtifact = testOCIArtifact()
	}
}

func withRulesfileConfigMapRef(name string) func(*artifactv1alpha1.Rulesfile) {
	return func(rf *artifactv1alpha1.Rulesfile) {
		rf.Spec.ConfigMapRef = &commonv1alpha1.ConfigMapRef{Name: name}
	}
}

func withInlineRules(yamlContent string) func(*artifactv1alpha1.Rulesfile) {
	return func(rf *artifactv1alpha1.Rulesfile) {
		rf.Spec.InlineRules = &apiextensionsv1.JSON{Raw: []byte(yamlContent)}
	}
}

func newTestReconciler(t *testing.T, objs ...client.Object) (*RulesfileAggregatorReconciler, client.Client) {
	t.Helper()
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}, &artifactv1alpha1.ArtifactNode{}).
		Build()
	return NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil), cl
}

func newTestReconcilerWithIndex(t *testing.T, objs ...client.Object) (*RulesfileAggregatorReconciler, client.Client) {
	t.Helper()
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}).
		WithIndex(&artifactv1alpha1.Rulesfile{}, index.ConfigMapOnRulesfile, index.RulesfileByConfigMapRef).
		Build()
	return NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil), cl
}

func newTestReconcilerWithPluginIndex(t *testing.T, objs ...client.Object) *RulesfileAggregatorReconciler {
	t.Helper()
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}).
		WithIndex(&artifactv1alpha1.Rulesfile{}, index.PluginOnRulesfile, index.RulesfileByPluginDependency).
		Build()
	return NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
}

func newTestReconcilerWithPuller(t *testing.T, mockPuller puller.Puller, objs ...client.Object) (*RulesfileAggregatorReconciler, client.Client) {
	t.Helper()
	r, cl := newTestReconciler(t, objs...)
	r.ociPuller = mockPuller
	return r, cl
}

func TestReconcile_NotFound(t *testing.T) {
	r, _ := newTestReconciler(t)
	result, err := r.Reconcile(context.Background(), testutil.Request("nonexistent"))
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)
}

func TestReconcile_MissingCacheOwner(t *testing.T) {
	const (
		sharedBlob   = "shared"
		grace        = "grace"
		readError    = "read error"
		persistError = "persist error"
	)
	for _, scenario := range []string{"unreferenced", sharedBlob, grace, readError, persistError} {
		t.Run(scenario, func(t *testing.T) {
			cacheDir := t.TempDir()
			r := newTestReconcilerWithCacheAndPuller(t, nil, cacheDir)
			if scenario == grace {
				r.cache = artifactcache.NewCache(cacheDir)
				require.NoError(t, r.cache.Load())
			}
			platforms := []string{""}
			paths := make([]string, 0, len(platforms))
			for _, platform := range platforms {
				path := artifactcache.BlobPath(cacheDir, string(artifact.KindRulesfile), "repo:tag", testRulesfileDigest, "", "")
				require.NoError(t, cachefake.WriteBlob(path, []byte("retained content"), 0o644))
				require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, platform, path))
				if scenario == sharedBlob {
					require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, "other", platform, path))
				}
				paths = append(paths, path)
			}

			originalClient := r.Client
			if scenario == readError {
				r.Client = fake.NewClientBuilder().WithScheme(r.Scheme).WithInterceptorFuncs(testutil.FailGet(fmt.Errorf("API unavailable"))).Build()
			}
			snapshot := filepath.Join(cacheDir, "index.json")
			if scenario == persistError {
				require.NoError(t, os.Rename(snapshot, snapshot+".backup"))
				require.NoError(t, os.Mkdir(snapshot, 0o750))
			}
			_, err := r.Reconcile(t.Context(), testutil.Request(testRulesfileName))
			if scenario == readError || scenario == persistError {
				require.Error(t, err)
				require.NotEmpty(t, r.cache.Owners(string(artifact.KindRulesfile)), "failed cleanup must retain the live index")
				for _, path := range paths {
					require.FileExists(t, path)
				}
				r.Client = originalClient
				if scenario == persistError {
					require.NoError(t, os.Remove(snapshot))
					require.NoError(t, os.Rename(snapshot+".backup", snapshot))
				}
				reloaded := artifactcache.NewCache(cacheDir)
				require.NoError(t, reloaded.Load())
				require.Contains(t, reloaded.Owners(string(artifact.KindRulesfile)), types.NamespacedName{
					Namespace: testutil.TestNamespace, Name: testRulesfileName,
				}, "failed cleanup must retain the durable index")
				_, err = r.Reconcile(t.Context(), testutil.Request(testRulesfileName))
			}
			require.NoError(t, err)
			require.NotContains(t, r.cache.Owners(string(artifact.KindRulesfile)), types.NamespacedName{
				Namespace: testutil.TestNamespace, Name: testRulesfileName,
			})
			reloaded := artifactcache.NewCache(cacheDir)
			require.NoError(t, reloaded.Load())
			require.NotContains(t, reloaded.Owners(string(artifact.KindRulesfile)), types.NamespacedName{
				Namespace: testutil.TestNamespace, Name: testRulesfileName,
			}, "successful cleanup must survive restart")
			removed, err := r.cache.Sweep(t.Context())
			require.NoError(t, err)
			require.Zero(t, removed, "shared/grace blobs are protected; immediate mode already removed unreferenced blobs")
			for _, path := range paths {
				if scenario == sharedBlob || scenario == grace {
					require.FileExists(t, path)
					require.True(t, r.cache.BlobExists(path))
				} else {
					require.NoFileExists(t, path)
					require.NoFileExists(t, path+artifactcache.PermSuffix)
				}
			}
			response := httptest.NewRecorder()
			artifactserver.New(r.cache).Handler().ServeHTTP(response, httptest.NewRequestWithContext(
				t.Context(), http.MethodGet, "/v1/artifacts/rulesfiles/default/"+testRulesfileName+"?digest="+testRulesfileDigest, http.NoBody,
			))
			require.Equal(t, http.StatusServiceUnavailable, response.Code, "a removed name must not serve even a shared or retained blob")
		})
	}
}

func TestSetupWithManager_ReconcilesPersistedCacheOwners(t *testing.T) {
	for _, tc := range []struct {
		name      string
		namespace string
	}{
		{name: "default namespace", namespace: testutil.TestNamespace},
		{name: "custom namespace", namespace: "cache-owner-recovery"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			environment := &envtest.Environment{
				CRDDirectoryPaths:     []string{testutil.CRDDirPath()},
				ErrorIfCRDPathMissing: true,
			}
			cfg, err := environment.Start()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, environment.Stop()) })

			scheme := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
			skipNameValidation := true
			mgr, err := ctrl.NewManager(cfg, ctrl.Options{
				Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
				Controller: controllerconfig.Controller{SkipNameValidation: &skipNameValidation},
			})
			require.NoError(t, err)
			for _, idx := range index.InstanceOperator {
				require.NoError(t, mgr.GetFieldIndexer().IndexField(t.Context(), idx.Object, idx.Field, idx.ExtractValueFn))
			}
			direct, err := client.New(cfg, client.Options{Scheme: scheme})
			require.NoError(t, err)
			survivor := newTestRulesfile(withRulesfileOCI())
			if tc.namespace != testutil.TestNamespace {
				require.NoError(t, direct.Create(t.Context(), &corev1.Namespace{
					ObjectMeta: metav1.ObjectMeta{Name: tc.namespace},
				}))
			}
			survivor.Name = "survivor"
			survivor.Namespace = tc.namespace
			require.NoError(t, direct.Create(t.Context(), survivor))

			seed := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(0))
			require.NoError(t, seed.Load())
			missingPath := artifactcache.BlobPath(seed.Dir(), string(artifact.KindRulesfile), "deleted:tag", testRulesfileDigest, "", "")
			sharedPath := artifactcache.BlobPath(seed.Dir(), string(artifact.KindRulesfile), "shared:tag", testRulesfileDigest, "", "")
			require.NoError(t, cachefake.WriteBlob(missingPath, []byte("deleted content"), 0o644))
			require.NoError(t, cachefake.WriteBlob(sharedPath, []byte("surviving content"), 0o644))
			require.NoError(t, cachefake.Reference(seed, string(artifact.KindRulesfile), tc.namespace, "missing", "", missingPath))
			require.NoError(t, cachefake.Reference(seed, string(artifact.KindRulesfile), tc.namespace, "missing-shared", "", sharedPath))
			require.NoError(t, cachefake.Reference(seed, string(artifact.KindRulesfile), tc.namespace, survivor.Name, "", sharedPath))
			cache := artifactcache.NewCache(seed.Dir(), artifactcache.WithEvictionGracePeriod(0))
			require.NoError(t, cache.Load())
			r := NewRulesfileAggregatorReconciler(mgr.GetClient(), scheme, events.NewFakeRecorder(100), cache)
			// A failed registry fetch must not remove a still-existing owner's previous reference.
			r.ociPuller = &pullerfake.MockOCIPuller{FetchConfigErr: fmt.Errorf("registry unavailable")}
			require.NoError(t, r.SetupWithManager(mgr))

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- mgr.Start(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(10 * time.Second):
					t.Error("manager did not stop")
				}
			})

			// Neither missing name has ever existed in this API server. Only the controller's
			// persisted-owner source can enqueue it; this test never invokes Reconcile or a queue.
			require.Eventually(t, func() bool {
				_, missing := cache.Lookup(string(artifact.KindRulesfile), tc.namespace, "missing", "")
				_, sharedFound := cache.Lookup(string(artifact.KindRulesfile), tc.namespace, "missing-shared", "")
				return !missing && !sharedFound
			}, 10*time.Second, 20*time.Millisecond)
			require.Eventually(t, func() bool {
				current := &artifactv1alpha1.Rulesfile{}
				if err := direct.Get(t.Context(), client.ObjectKeyFromObject(survivor), current); err != nil {
					return false
				}
				condition := apimeta.FindStatusCondition(current.Status.Conditions, commonv1alpha1.ConditionProgrammed.String())
				return condition != nil && condition.Status == metav1.ConditionFalse
			}, 10*time.Second, 20*time.Millisecond, "the existing owner must also reconcile through the synced informer")
			require.Equal(t, []types.NamespacedName{{Namespace: tc.namespace, Name: survivor.Name}}, cache.Owners(string(artifact.KindRulesfile)))
			require.NoFileExists(t, missingPath)
			require.FileExists(t, sharedPath)
			reloaded := artifactcache.NewCache(seed.Dir())
			require.NoError(t, reloaded.Load())
			require.Equal(t, cache.Owners(string(artifact.KindRulesfile)), reloaded.Owners(string(artifact.KindRulesfile)))

			for _, name := range []string{"missing", "missing-shared", survivor.Name} {
				response := httptest.NewRecorder()
				request := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
					"/v1/artifacts/rulesfiles/"+tc.namespace+"/"+name+"?digest="+testRulesfileDigest, http.NoBody)
				artifactserver.New(cache).Handler().ServeHTTP(response, request)
				if name == survivor.Name {
					require.Equal(t, http.StatusOK, response.Code)
					require.Equal(t, "surviving content", response.Body.String())
				} else {
					require.Equal(t, http.StatusServiceUnavailable, response.Code)
				}
			}
		})
	}
}

// Parent status can land after a reconcile observed an older cached healthy value.
// With no further child/spec events, the parent's own status event must restore the
// aggregate, and the resulting self-event must not cause an endless status-write loop.
func TestSetupWithManager_ConvergesAfterParentStatusUpdate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		condition *metav1.Condition
	}{
		{name: "pending condition", condition: &metav1.Condition{
			Type: "Programmed", Status: metav1.ConditionUnknown, Reason: "Pending", Message: "Intermediate aggregate",
		}},
		{name: "missing condition"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			environment := &envtest.Environment{
				CRDDirectoryPaths:     []string{testutil.CRDDirPath()},
				ErrorIfCRDPathMissing: true,
			}
			cfg, err := environment.Start()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, environment.Stop()) })
			scheme := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
			skipNameValidation := true
			mgr, err := ctrl.NewManager(cfg, ctrl.Options{
				Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}, HealthProbeBindAddress: "0",
				Controller: controllerconfig.Controller{SkipNameValidation: &skipNameValidation},
			})
			require.NoError(t, err)
			for _, idx := range index.InstanceOperator {
				require.NoError(t, mgr.GetFieldIndexer().IndexField(t.Context(), idx.Object, idx.Field, idx.ExtractValueFn))
			}
			direct, err := client.New(cfg, client.Options{Scheme: scheme})
			require.NoError(t, err)
			cached, err := client.NewWithWatch(cfg, client.Options{
				Scheme: scheme, Cache: &client.CacheOptions{Reader: mgr.GetCache()},
			})
			require.NoError(t, err)
			var statusApplies atomic.Int32
			counted := interceptor.NewClient(cached, interceptor.Funcs{
				SubResourceApply: func(
					ctx context.Context, cl client.Client, subresource string,
					obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption,
				) error {
					if subresource == testStatusSubresource {
						statusApplies.Add(1)
					}
					return cl.SubResource(subresource).Apply(ctx, obj, opts...)
				},
			})
			r := NewRulesfileAggregatorReconciler(counted, scheme, events.NewFakeRecorder(100), nil)
			require.NoError(t, r.SetupWithManager(mgr))

			parent := newTestRulesfile()
			require.NoError(t, direct.Create(t.Context(), parent))
			require.NoError(t, direct.Create(t.Context(), newTestNode()))
			require.NoError(t, direct.Create(t.Context(), testutil.NewTestFalco()))
			pod := testutil.NewRunningFalcoPod()
			pod.Spec.Containers = []corev1.Container{{Name: "falco", Image: "unused"}}
			require.NoError(t, direct.Create(t.Context(), pod))
			pod.Status.Phase = corev1.PodRunning
			require.NoError(t, direct.Status().Update(t.Context(), pod))
			child := testutil.NewReportingArtifactNode(artifact.KindRulesfile, parent.Name)
			child.Spec.Artifacts[0].UID = string(parent.UID)
			require.NoError(t, direct.Create(t.Context(), child))
			child.Status.Artifacts = []artifactv1alpha1.NodeArtifactStatus{{Kind: artifact.KindRulesfile, Name: parent.Name, UID: string(parent.UID)}}
			child.Status.Artifacts[0].Conditions = []metav1.Condition{{
				Type: "Programmed", Status: metav1.ConditionTrue, Reason: "Programmed",
				Message: "Installed", ObservedGeneration: parent.Generation, LastTransitionTime: metav1.Now(),
			}}
			require.NoError(t, direct.Status().Update(t.Context(), child))
			childVersion := child.ResourceVersion

			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- mgr.Start(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(10 * time.Second):
					t.Error("manager did not stop")
				}
			})
			key := client.ObjectKeyFromObject(parent)
			healthy := func(cl client.Reader) bool {
				current := &artifactv1alpha1.Rulesfile{}
				if err := cl.Get(ctx, key, current); err != nil {
					return false
				}
				condition := apimeta.FindStatusCondition(current.Status.Conditions, "Programmed")
				return condition != nil && condition.Status == metav1.ConditionTrue &&
					condition.ObservedGeneration == current.Generation
			}
			waitForQuiet := func() {
				t.Helper()
				testutil.WaitForQuiet(t, func() uint64 { return uint64(statusApplies.Load()) },
					500*time.Millisecond, 5*time.Second, "status Apply calls must settle")
			}
			require.Eventually(t, func() bool { return healthy(direct) && healthy(mgr.GetClient()) },
				10*time.Second, 20*time.Millisecond)
			waitForQuiet()
			require.NoError(t, direct.Get(ctx, key, parent))
			generation := parent.Generation
			beforeCorrection := statusApplies.Load()

			// Simulate an intermediate aggregate write landing after the healthy-child event
			// was consumed. No child update, spec change or manual reconcile follows this write.
			if tc.condition == nil {
				apimeta.RemoveStatusCondition(&parent.Status.Conditions, "Programmed")
			} else {
				condition := *tc.condition
				condition.ObservedGeneration = generation
				apimeta.SetStatusCondition(&parent.Status.Conditions, condition)
			}
			require.NoError(t, direct.Status().Update(ctx, parent))
			require.Equal(t, generation, parent.Generation)
			require.Eventually(t, func() bool { return healthy(direct) && healthy(mgr.GetClient()) },
				5*time.Second, 20*time.Millisecond, "a status-only parent event must restore the healthy child aggregate")
			waitForQuiet()
			afterCorrection := statusApplies.Load()
			require.Positive(t, afterCorrection-beforeCorrection, "recovery must apply corrected status")
			require.LessOrEqual(t, afterCorrection-beforeCorrection, int32(3), "self-events must not cause a status-write storm")
			require.Never(t, func() bool { return statusApplies.Load() != afterCorrection },
				500*time.Millisecond, 20*time.Millisecond, "a settled aggregate must remain a write-free no-op")
			require.NoError(t, direct.Get(ctx, key, parent))
			require.Equal(t, generation, parent.Generation, "recovery must not require a spec update")
			require.NoError(t, direct.Get(ctx, client.ObjectKeyFromObject(child), child))
			require.Equal(t, childVersion, child.ResourceVersion, "the child must remain unchanged throughout recovery")
		})
	}
}

func TestReconcile_MetadataFailurePreservesFinalConditionAndAvoidsWrites(t *testing.T) {
	for _, tc := range []struct {
		name             string
		programmed       metav1.ConditionStatus
		programmedReason string
	}{
		{name: "healthy child", programmed: metav1.ConditionTrue, programmedReason: "Programmed"},
		{name: "pending child", programmed: metav1.ConditionUnknown, programmedReason: "Pending"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetchErr := fmt.Errorf("registry down")
			parent := newTestRulesfile(withRulesfileOCI())
			parent.Generation = 1
			child := testutil.NewReportingArtifactNode(artifact.KindRulesfile, parent.Name)
			child.Status.Artifacts[0].Conditions = []metav1.Condition{
				{Type: "Programmed", Status: tc.programmed, Reason: tc.programmedReason, ObservedGeneration: 1},
				{Type: "ResolvedRefs", Status: metav1.ConditionTrue, Reason: "ReferenceResolved", ObservedGeneration: 1},
			}
			scheme := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
			var statusApplies int
			cl := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(parent, child, newTestNode(), testutil.NewTestFalco(), testutil.NewRunningFalcoPod()).
				WithStatusSubresource(&artifactv1alpha1.Rulesfile{}, &artifactv1alpha1.ArtifactNode{}).
				WithInterceptorFuncs(interceptor.Funcs{
					SubResourceApply: func(
						ctx context.Context, c client.Client, subresource string,
						obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption,
					) error {
						if subresource == testStatusSubresource {
							statusApplies++
						}
						return c.SubResource(subresource).Apply(ctx, obj, opts...)
					},
				}).Build()
			r := NewRulesfileAggregatorReconciler(cl, scheme, events.NewFakeRecorder(100), nil)
			r.ociPuller = &pullerfake.MockOCIPuller{FetchConfigErr: fetchErr}
			ctx := t.Context()
			request := testutil.Request(parent.Name)
			_, err := r.Reconcile(ctx, request)
			require.ErrorIs(t, err, fetchErr)
			require.NoError(t, cl.Get(ctx, request.NamespacedName, parent))
			failure := apimeta.FindStatusCondition(parent.Status.Conditions, "Programmed")
			require.NotNil(t, failure)
			require.Equal(t, metav1.ConditionFalse, failure.Status)
			// Backdating makes transient True -> False restamping observable without sleeping.
			oldTransition := metav1.NewTime(time.Now().Add(-time.Hour)).Rfc3339Copy()
			failure.LastTransitionTime = oldTransition
			require.NoError(t, cl.Status().Update(ctx, parent))
			beforeRetry := statusApplies
			for range 3 {
				_, err = r.Reconcile(ctx, request)
				require.ErrorIs(t, err, fetchErr, "the original error must still drive normal retry backoff")
				require.NoError(t, cl.Get(ctx, request.NamespacedName, parent))
				failure = apimeta.FindStatusCondition(parent.Status.Conditions, "Programmed")
				require.NotNil(t, failure)
				assert.Equal(t, metav1.ConditionFalse, failure.Status)
				assert.True(t, failure.LastTransitionTime.Equal(&oldTransition), "only the final condition is an observable transition")
			}
			require.Equal(t, beforeRetry, statusApplies, "an unchanged metadata failure must not generate status self-events")

			// A real child reference failure must still reach the parent while metadata fails.
			require.NoError(t, cl.Get(ctx, client.ObjectKeyFromObject(child), child))
			apimeta.SetStatusCondition(&child.Status.Artifacts[0].Conditions, metav1.Condition{
				Type: "ResolvedRefs", Status: metav1.ConditionFalse, Reason: "ReferenceNotFound",
				Message: "Missing reference", ObservedGeneration: parent.Generation,
			})
			require.NoError(t, cl.Status().Update(ctx, child))
			_, err = r.Reconcile(ctx, request)
			require.ErrorIs(t, err, fetchErr)
			require.Equal(t, beforeRetry+1, statusApplies)
			require.NoError(t, cl.Get(ctx, request.NamespacedName, parent))
			references := apimeta.FindStatusCondition(parent.Status.Conditions, "ResolvedRefs")
			require.NotNil(t, references)
			assert.Equal(t, metav1.ConditionFalse, references.Status)
			assert.Equal(t, "ReferenceNotFound", references.Reason)
			failure = apimeta.FindStatusCondition(parent.Status.Conditions, "Programmed")
			require.NotNil(t, failure)
			assert.True(t, failure.LastTransitionTime.Equal(&oldTransition))
		})
	}
}

func TestReconcile_GetError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, _ client.Object, _ ...client.GetOption) error {
				return fmt.Errorf("api server error")
			},
		}).
		Build()
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.Error(t, err)
}

func TestReconcile_NoMatchingNodes(t *testing.T) {
	rf := newTestRulesfile()
	r, cl := newTestReconciler(t, rf)

	result, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.NoError(t, err)
	assert.Equal(t, ctrl.Result{}, result)

	got := &artifactv1alpha1.Rulesfile{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(rf), got))
	cond := apimeta.FindStatusCondition(got.Status.Conditions, commonv1alpha1.ConditionProgrammed.String())
	require.NotNil(t, cond)
	assert.Equal(t, metav1.ConditionUnknown, cond.Status)
}

func TestReconcile_NoSourcesClearsCachedMetadata(t *testing.T) {
	rf := newTestRulesfile(withInlineRules(`[{"required_engine_version":15}]`))
	rf.Generation = 3
	r, cl := newTestReconciler(t, rf)

	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.NoError(t, err)

	withSource := &artifactv1alpha1.Rulesfile{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(rf), withSource))
	require.NotNil(t, withSource.Status.ArtifactMeta)
	require.NotEmpty(t, withSource.Status.ArtifactMetaSourcesHash)

	withSource.Spec.InlineRules = nil
	withSource.Generation++
	require.NoError(t, cl.Update(context.Background(), withSource))
	_, err = r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.NoError(t, err)

	withoutSources := &artifactv1alpha1.Rulesfile{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(rf), withoutSources))
	assert.Nil(t, withoutSources.Status.ArtifactMeta)
	assert.Empty(t, withoutSources.Status.ArtifactMetaSourcesHash)
	assert.Equal(t, withSource.Generation, withoutSources.Status.ObservedGeneration)
}

func TestReconcile_ListMatchingNodesError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	rf := newTestRulesfile()
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(rf).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*corev1.NodeList); ok {
					return fmt.Errorf("node list failed")
				}
				return c.List(ctx, list, opts...)
			},
		}).
		Build()
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.Error(t, err)
}

func TestHandleDeletion_EvictsCacheEntry(t *testing.T) {
	rf := newTestRulesfile()
	cacheDir := t.TempDir()
	r := newTestReconcilerWithCacheAndPuller(t, nil, cacheDir, rf)

	blobPath := filepath.Join(cacheDir, "blobs", "own")
	require.NoError(t, cachefake.WriteBlob(blobPath, []byte("x"), 0o644))
	require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "", blobPath))

	// No node lists or reports on this Rulesfile, so the deletion evicts the cache entry.
	_, err := shared.HandleDeletion(context.Background(), r.aggregation(), rf)
	require.NoError(t, err)

	_, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	assert.False(t, ok)
	_, statErr := os.Stat(blobPath)
	assert.True(t, os.IsNotExist(statErr), "exclusively-referenced blob must be removed from disk")
}

func TestHandleDeletion_SharedBlobSurvivesEviction(t *testing.T) {
	rf := newTestRulesfile()
	cacheDir := t.TempDir()
	r := newTestReconcilerWithCacheAndPuller(t, nil, cacheDir, rf)

	// Two Rulesfile CRs reference the same content-addressed blob; deleting one decrements
	// the refcount and leaves the file in place.
	sharedBlob := filepath.Join(cacheDir, "blobs", "shared")
	require.NoError(t, cachefake.WriteBlob(sharedBlob, []byte("y"), 0o644))
	require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "", sharedBlob))
	require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, "other-rulesfile", "", sharedBlob))

	_, err := shared.HandleDeletion(context.Background(), r.aggregation(), rf)
	require.NoError(t, err)

	_, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	assert.False(t, ok)

	got, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, "other-rulesfile", "")
	require.True(t, ok, "other CR's entry for the shared blob must survive")
	assert.Equal(t, sharedBlob, got)
	_, statErr := os.Stat(sharedBlob)
	assert.NoError(t, statErr, "shared blob must survive: another CR still references it")
}

func TestHandleDeletion_NodesRemaining_DoesNotEvictCache(t *testing.T) {
	rf := newTestRulesfile()
	rfNode := testutil.NewReportingArtifactNode("Rulesfile", testRulesfileName)
	cacheDir := t.TempDir()
	r := newTestReconcilerWithCacheAndPuller(t, nil, cacheDir, rf, rfNode)

	blobPath := filepath.Join(cacheDir, "blobs", "own")
	require.NoError(t, cachefake.WriteBlob(blobPath, []byte("x"), 0o644))
	require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "", blobPath))

	_, err := shared.HandleDeletion(context.Background(), r.aggregation(), rf)
	require.NoError(t, err)

	got, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	require.True(t, ok, "cache entry must survive while a node object still exists")
	assert.Equal(t, blobPath, got)
}

func TestFetchAndCacheArtifactMeta_NoSources(t *testing.T) {
	rf := newTestRulesfile()
	r, _ := newTestReconciler(t, rf)

	rf.Status.ArtifactMeta = &commonv1alpha1.ArtifactMeta{Digest: "old"}
	rf.Status.ArtifactMetaSourcesHash = "old"
	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	assert.Nil(t, rf.Status.ArtifactMeta)
	assert.Empty(t, rf.Status.ArtifactMetaSourcesHash)
}

func TestFetchAndCacheArtifactMeta_OCICacheHit(t *testing.T) {
	mockPuller := &pullerfake.MockOCIPuller{}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	specHash, err := artifact.ComputeOCIArtifactSpecHash(rf.Spec.OCIArtifact)
	require.NoError(t, err)
	rf.Status.ArtifactMeta = &commonv1alpha1.ArtifactMeta{
		SpecHash: specHash,
		Digest:   "sha256:abc",
	}
	sources, err := artifact.ResolveRulesfileSources(t.Context(), &artifact.Fetcher{K8sClient: r.Client}, rf)
	require.NoError(t, err)
	rf.Status.ArtifactMetaSourcesHash, err = sources.Hash()
	require.NoError(t, err)

	err = r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	assert.Empty(t, mockPuller.FetchConfigCalls)
}

func TestFetchAndCacheArtifactMeta_OCICacheMiss(t *testing.T) {
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{{Name: "engine_version", Version: "0.36.0"}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(withRulesfileOCI())
	rf.Spec.OCIArtifact.Image.Repository = "test/rulesfile"
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	assert.Len(t, mockPuller.FetchConfigCalls, 1)
	assert.Equal(t, []string{"ghcr.io/test/rulesfile@" + testRulesfileDigest}, mockPuller.PulledRefs())
	require.NotNil(t, rf.Status.ArtifactMeta)
	assert.Equal(t, testRulesfileDigest, rf.Status.ArtifactMeta.Digest)
	require.Len(t, rf.Status.ArtifactMeta.Requirements, 1)
}

func TestFetchAndCacheArtifactMeta_OCIFetchConfigError(t *testing.T) {
	mockPuller := &pullerfake.MockOCIPuller{
		FetchConfigErr: fmt.Errorf("registry unavailable"),
	}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registry unavailable")
	// Records the failure as a Kubernetes event on the Rulesfile.
	testutil.RequireEvents(t, r.recorder.(*events.FakeRecorder).Events,
		[]string{"Warning OCIArtifactProgramFailed Failed to fetch OCI config layer: registry unavailable"})
}

func TestFetchAndCacheArtifactMeta_OCIContentFetchError(t *testing.T) {
	// The content layer is the only source of required_engine_version and
	// required_plugin_versions, so a content fetch error is fatal and metadata is not persisted.
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{},
		ConfigDigest: testRulesfileDigest,
		PullErr:      fmt.Errorf("content layer missing"),
	}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "content layer missing")
	assert.Nil(t, rf.Status.ArtifactMeta, "must not persist metadata computed from an incomplete fetch")
	testutil.RequireEvents(t, r.recorder.(*events.FakeRecorder).Events,
		[]string{`Warning OCIArtifactProgramFailed Failed to fetch OCI content layer: pull "ghcr.io/test/rulesfile@` +
			testRulesfileDigest + `" (` + goruntime.GOOS + "/" + goruntime.GOARCH + `): content layer missing`})
}

func TestFetchAndCacheArtifactMeta_OCIWithContentRequirements(t *testing.T) {
	// Content YAML declares engine version requirement.
	yamlContent := []byte(testEngine22Rules)
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{},
		ConfigDigest: testRulesfileDigest,
		RulesContent: yamlContent,
	}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
	// engine_version from YAML content should appear in requirements.
	assert.NotEmpty(t, rf.Status.ArtifactMeta.Requirements)
}

func TestFetchAndCacheArtifactMeta_ConfigMap(t *testing.T) {
	yamlContent := `- required_engine_version: 15`
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data:       map[string]string{commonv1alpha1.ConfigMapRulesKey: yamlContent},
	}
	rf := newTestRulesfile(withRulesfileConfigMapRef("my-rules-cm"))
	r, _ := newTestReconciler(t, rf, cm)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
}

func TestFetchAndCacheArtifactMeta_ConfigMapMissing(t *testing.T) {
	rf := newTestRulesfile(withRulesfileConfigMapRef("missing-cm"))
	r, _ := newTestReconciler(t, rf)
	previousMeta := &commonv1alpha1.ArtifactMeta{
		Requirements: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "15"}},
	}
	rf.Status.ArtifactMeta = previousMeta.DeepCopy()
	rf.Status.ArtifactMetaSourcesHash = "previous-sources"

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `fetch ConfigMap "missing-cm"`)
	assert.Equal(t, previousMeta, rf.Status.ArtifactMeta,
		"an unreadable configured source must not replace the last complete aggregate")
	assert.Equal(t, "previous-sources", rf.Status.ArtifactMetaSourcesHash)
}

func TestFetchAndCacheArtifactMeta_ConfigMapRequiredKeyMissing(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data:       map[string]string{"other.yaml": testEngine22Rules},
	}
	rf := newTestRulesfile(withRulesfileConfigMapRef(cm.Name))
	r, _ := newTestReconciler(t, rf, cm)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `missing expected key "rules.yaml"`)
	assert.Nil(t, rf.Status.ArtifactMeta)
	assert.Empty(t, rf.Status.ArtifactMetaSourcesHash)
}

func TestFetchAndCacheArtifactMeta_InvalidSourceDoesNotPublishPartialAggregate(t *testing.T) {
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{{Name: "plugin_api_version", Version: "3.0.0"}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(withRulesfileOCI(), withInlineRules("{invalid"))
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse requirements from inline rules")
	assert.Nil(t, rf.Status.ArtifactMeta,
		"successful OCI metadata must not be published when another configured source is invalid")
	assert.Empty(t, rf.Status.ArtifactMetaSourcesHash)
}

func TestFetchAndCacheArtifactMeta_InlineRules(t *testing.T) {
	rf := newTestRulesfile(withInlineRules("- required_engine_version: 10"))
	r, _ := newTestReconciler(t, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
}

func TestFetchAndCacheArtifactMeta_AllDocumentsAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		configMapRules          string
		inlineRules             string
		correctedConfigMapRules string
		initialRequirements     []commonv1alpha1.ArtifactMetaRequirement
		correctedRequirements   []commonv1alpha1.ArtifactMetaRequirement
	}{
		{
			name:                    "legacy requirements across documents",
			configMapRules:          "- required_engine_version: 999\n---\n- required_engine_version: 0\n",
			inlineRules:             "- required_engine_version: 0.62.0\n- required_engine_version: 0.30.0\n",
			correctedConfigMapRules: "- required_engine_version: 0\n---\n- required_engine_version: 26\n",
			initialRequirements: []commonv1alpha1.ArtifactMetaRequirement{
				{Name: "engine_version", Version: "999"}, {Name: "engine_version_semver", Version: "0.62.0"},
			},
			correctedRequirements: []commonv1alpha1.ArtifactMetaRequirement{
				{Name: "engine_version", Version: "26"}, {Name: "engine_version_semver", Version: "0.62.0"},
			},
		},
		{
			name:                    "semantic requirements across documents",
			configMapRules:          "- required_engine_version: 0.70.0\n---\n- required_engine_version: 0.20.0\n",
			inlineRules:             "- required_engine_version: 99\n- required_engine_version: 15\n",
			correctedConfigMapRules: "- required_engine_version: 0.20.0\n---\n- required_engine_version: 0.65.0\n",
			initialRequirements: []commonv1alpha1.ArtifactMetaRequirement{
				{Name: "engine_version", Version: "99"}, {Name: "engine_version_semver", Version: "0.70.0"},
			},
			correctedRequirements: []commonv1alpha1.ArtifactMetaRequirement{
				{Name: "engine_version", Version: "99"}, {Name: "engine_version_semver", Version: "0.65.0"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cm := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "multi-document", Namespace: testutil.TestNamespace},
				Data:       map[string]string{commonv1alpha1.ConfigMapRulesKey: tc.configMapRules},
			}
			rf := newTestRulesfile(withRulesfileOCI(), withRulesfileConfigMapRef(cm.Name),
				withInlineRules(tc.inlineRules))
			mockPuller := &pullerfake.MockOCIPuller{
				ConfigDigest: testRulesfileDigest,
				RulesContent: []byte("- required_engine_version: 0\n---\n- required_plugin_versions:\n    - name: container\n      version: 0.7.0\n"),
			}
			r, cl := newTestReconcilerWithPuller(t, mockPuller, rf, cm)
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			assert.Equal(t, tc.initialRequirements, rf.Status.ArtifactMeta.Requirements)
			assert.Equal(t, []commonv1alpha1.ArtifactMetaDependency{{Name: "container", Version: "0.7.0"}}, rf.Status.ArtifactMeta.Dependencies)
			previousMeta, previousHash := rf.Status.ArtifactMeta.DeepCopy(), rf.Status.ArtifactMetaSourcesHash
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			assert.Len(t, mockPuller.PulledRefs(), 1, "unchanged inputs must remain a cache hit")

			cm.Data[commonv1alpha1.ConfigMapRulesKey] = "- required_engine_version: 0\n---\nkey: [unclosed"
			require.NoError(t, cl.Update(ctx, cm))
			require.Error(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			assert.Equal(t, previousMeta, rf.Status.ArtifactMeta, "later parse failures must not publish a partial aggregate")
			assert.Equal(t, previousHash, rf.Status.ArtifactMetaSourcesHash)

			cm.Data[commonv1alpha1.ConfigMapRulesKey] = tc.correctedConfigMapRules
			require.NoError(t, cl.Update(ctx, cm))
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			assert.Equal(t, tc.correctedRequirements, rf.Status.ArtifactMeta.Requirements)
			assert.NotEqual(t, previousHash, rf.Status.ArtifactMetaSourcesHash)
			assert.Equal(t, testRulesfileDigest, rf.Status.ArtifactMeta.Digest, "a local correction must not refresh the OCI tag")
		})
	}
}

func TestFetchAndCacheArtifactMeta_ConfigMapAndInlineRules(t *testing.T) {
	// ConfigMap has no requirements; InlineRules declares required_engine_version.
	// Both sources are parsed into ArtifactMeta.Requirements.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data:       map[string]string{commonv1alpha1.ConfigMapRulesKey: "- rule: plain\n  condition: true\n  output: x\n  desc: d\n  priority: DEBUG"},
	}
	rf := newTestRulesfile(
		withRulesfileConfigMapRef("my-rules-cm"),
		withInlineRules(`- required_engine_version: "0.30.0"`),
	)
	r, _ := newTestReconciler(t, rf, cm)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
	require.Len(t, rf.Status.ArtifactMeta.Requirements, 1)
	assert.Equal(t, "engine_version_semver", rf.Status.ArtifactMeta.Requirements[0].Name)
	assert.Equal(t, "0.30.0", rf.Status.ArtifactMeta.Requirements[0].Version)
}

func TestFetchAndCacheArtifactMeta_AllConfiguredSources(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data: map[string]string{
			commonv1alpha1.ConfigMapRulesKey: `- required_engine_version: 15`,
		},
	}
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{{Name: "plugin_api_version", Version: "3.0.0"}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(
		withRulesfileOCI(),
		withRulesfileConfigMapRef(cm.Name),
		withInlineRules(`- required_engine_version: "0.30.0"`),
	)
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf, cm)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
	assert.ElementsMatch(t, []commonv1alpha1.ArtifactMetaRequirement{
		{Name: "plugin_api_version", Version: "3.0.0"},
		{Name: "engine_version", Version: "15"},
		{Name: "engine_version_semver", Version: "0.30.0"},
	}, rf.Status.ArtifactMeta.Requirements,
		"requirements from OCI, ConfigMap, and inline rules must all be aggregated")
}

func TestFetchAndCacheArtifactMeta_ConfigMapChangeRebuildsCompleteAggregate(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data: map[string]string{
			commonv1alpha1.ConfigMapRulesKey: `- required_engine_version: 15`,
		},
	}
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{{Name: "plugin_api_version", Version: "3.0.0"}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(withRulesfileOCI(), withRulesfileConfigMapRef(cm.Name))
	r, cl := newTestReconcilerWithPuller(t, mockPuller, rf, cm)

	require.NoError(t, r.fetchAndCacheArtifactMeta(context.Background(), rf))
	firstSourcesHash := rf.Status.ArtifactMetaSourcesHash
	ociSpecHash := rf.Status.ArtifactMeta.SpecHash
	assert.ElementsMatch(t, []commonv1alpha1.ArtifactMetaRequirement{
		{Name: "plugin_api_version", Version: "3.0.0"},
		{Name: "engine_version", Version: "15"},
	}, rf.Status.ArtifactMeta.Requirements)

	updatedCM := &corev1.ConfigMap{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(cm), updatedCM))
	updatedCM.Data[commonv1alpha1.ConfigMapRulesKey] = testEngine22Rules
	require.NoError(t, cl.Update(context.Background(), updatedCM))

	require.NoError(t, r.fetchAndCacheArtifactMeta(context.Background(), rf))
	assert.NotEqual(t, firstSourcesHash, rf.Status.ArtifactMetaSourcesHash)
	assert.Equal(t, ociSpecHash, rf.Status.ArtifactMeta.SpecHash,
		"a local source change must not change the OCI-only SpecHash used by blob lifecycle")
	assert.Len(t, mockPuller.FetchConfigCalls, 2, "a changed source invalidates the complete aggregate")
	assert.ElementsMatch(t, []commonv1alpha1.ArtifactMetaRequirement{
		{Name: "plugin_api_version", Version: "3.0.0"},
		{Name: "engine_version", Version: "22"},
	}, rf.Status.ArtifactMeta.Requirements, "requirements removed from a source must not remain stale")
}

func TestFetchAndCacheArtifactMeta_RemovingSourcesDropsTheirMetadata(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data: map[string]string{
			commonv1alpha1.ConfigMapRulesKey: `- required_engine_version: 15`,
		},
	}
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{{Name: "plugin_api_version", Version: "3.0.0"}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(
		withRulesfileOCI(),
		withRulesfileConfigMapRef(cm.Name),
		withInlineRules(`- required_engine_version: "0.30.0"`),
	)
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf, cm)

	require.NoError(t, r.fetchAndCacheArtifactMeta(context.Background(), rf))
	rf.Spec.ConfigMapRef = nil
	rf.Spec.InlineRules = nil
	require.NoError(t, r.fetchAndCacheArtifactMeta(context.Background(), rf))

	assert.Equal(t, []commonv1alpha1.ArtifactMetaRequirement{
		{Name: "plugin_api_version", Version: "3.0.0"},
	}, rf.Status.ArtifactMeta.Requirements)
}

func TestFetchAndCacheArtifactMeta_CombinesConstraintsWithoutMaskingConflicts(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data: map[string]string{commonv1alpha1.ConfigMapRulesKey: `
- required_engine_version: "0.62.0"
- required_plugin_versions:
  - name: container
    version: "0.5.0"
    alternatives:
    - name: cloudtrail
      version: "0.2.0"
    - name: aws
      version: "0.1.0"
`},
	}
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Requirements: []puller.ArtifactRequirement{
				{Name: "engine_version_semver", Version: "0.60.0"},
				{Name: "plugin_api_version", Version: "2.1.0"},
				{Name: "plugin_api_version", Version: "3.0.0"},
			},
			Dependencies: []puller.ArtifactDependency{{
				Name: "container", Version: "0.4.0",
				Alternatives: []puller.Dependency{{Name: "k8smeta", Version: "0.1.0"}},
			}},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(
		withRulesfileOCI(),
		withRulesfileConfigMapRef(cm.Name),
		withInlineRules(`
- required_engine_version: "0.57.0"
- required_plugin_versions:
  - name: container
    version: "0.4.0"
    alternatives:
    - name: k8smeta
      version: "0.1.0"
`),
	)
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf, cm)

	require.NoError(t, r.fetchAndCacheArtifactMeta(context.Background(), rf))
	require.NotNil(t, rf.Status.ArtifactMeta)
	assert.Equal(t, []commonv1alpha1.ArtifactMetaRequirement{
		{Name: "engine_version_semver", Version: "0.62.0"},
		{Name: "plugin_api_version", Version: "2.1.0"},
		{Name: "plugin_api_version", Version: "3.0.0"},
	}, rf.Status.ArtifactMeta.Requirements,
		"the strictest ordered requirement wins, while incompatible plugin API majors remain visible")
	assert.Equal(t, []commonv1alpha1.ArtifactMetaDependency{
		{
			Name: "container", Version: "0.4.0",
			Alternatives: []commonv1alpha1.ArtifactMetaDependencyVariant{{Name: "k8smeta", Version: "0.1.0"}},
		},
		{
			Name: "container", Version: "0.5.0",
			Alternatives: []commonv1alpha1.ArtifactMetaDependencyVariant{
				{Name: "cloudtrail", Version: "0.2.0"},
				{Name: "aws", Version: "0.1.0"},
			},
		},
	}, rf.Status.ArtifactMeta.Dependencies,
		"identical dependency groups are deduplicated, but distinct AND constraints remain visible")
}

func TestAppendYAMLRequirements_EngineVersionInt(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	content := []byte(testEngine22Rules)
	require.NoError(t, appendYAMLRequirements(meta, content))
	require.Len(t, meta.Requirements, 1)
	assert.Equal(t, "engine_version", meta.Requirements[0].Name)
	assert.Equal(t, "22", meta.Requirements[0].Version)
}

func TestAppendYAMLRequirements_EngineVersionSemver(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	content := []byte(`- required_engine_version: "0.36.0"`)
	require.NoError(t, appendYAMLRequirements(meta, content))
	require.Len(t, meta.Requirements, 1)
	assert.Equal(t, "engine_version_semver", meta.Requirements[0].Name)
}

func TestAppendYAMLRequirements_AllEngineDirectives(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []commonv1alpha1.ArtifactMetaRequirement
	}{
		{
			name: "later legacy directive cannot weaken requirement", content: "- required_engine_version: 999\n- required_engine_version: 0\n",
			want: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "999"}},
		},
		{
			name: "later semver directive cannot weaken requirement", content: "- required_engine_version: 999.0.0\n- required_engine_version: 0.0.0\n",
			want: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version_semver", Version: "999.0.0"}},
		},
		{
			name: "mixed capabilities remain distinct", content: "- required_engine_version: 26\n- required_engine_version: 0.62.0\n",
			want: []commonv1alpha1.ArtifactMetaRequirement{
				{Name: "engine_version", Version: "26"}, {Name: "engine_version_semver", Version: "0.62.0"},
			},
		},
		{
			name: "later document contributes requirements", content: "- required_engine_version: 0\n---\n- required_engine_version: 999\n",
			want: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "999"}},
		},
		{
			name: "quoted integer uses legacy capability", content: "- required_engine_version: '26'\n",
			want: []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "26"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			meta := &commonv1alpha1.ArtifactMeta{}
			require.NoError(t, appendYAMLRequirements(meta, []byte(tt.content)))
			artifact.DeduplicateArtifactMeta(meta)
			assert.Equal(t, tt.want, meta.Requirements)
		})
	}
}

func TestAppendYAMLRequirements_Empty(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	require.NoError(t, appendYAMLRequirements(meta, nil))
	assert.Empty(t, meta.Requirements)
	assert.Empty(t, meta.Dependencies)
}

func TestAppendYAMLRequirements_InvalidYAML(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	err := appendYAMLRequirements(meta, []byte("{invalid"))
	require.Error(t, err)
	assert.Empty(t, meta.Requirements)
}

func TestFindRulesfilesForNode(t *testing.T) {
	rf := newTestRulesfile()
	r, _ := newTestReconciler(t, rf)

	reqs := controllerhelper.EnqueueAllOfType(context.Background(), r.Client, &artifactv1alpha1.RulesfileList{})
	require.Len(t, reqs, 1)
	assert.Equal(t, testRulesfileName, reqs[0].Name)
}

func TestFindRulesfilesForNode_ListError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, _ ...client.ListOption) error {
				if _, ok := list.(*artifactv1alpha1.RulesfileList); ok {
					return fmt.Errorf("list error")
				}
				return nil
			},
		}).
		Build()
	reqs := controllerhelper.EnqueueAllOfType(context.Background(), cl, &artifactv1alpha1.RulesfileList{})
	assert.Nil(t, reqs)
}

func TestFindRulesfilesForConfigMap(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
	}
	rf := newTestRulesfile(withRulesfileConfigMapRef("my-rules-cm"))
	r, _ := newTestReconcilerWithIndex(t, rf, cm)

	reqs := r.findRulesfilesForConfigMap(context.Background(), cm)
	require.Len(t, reqs, 1)
	assert.Equal(t, testRulesfileName, reqs[0].Name)
}

func TestFindRulesfilesForConfigMap_ListError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, _ ...client.ListOption) error {
				if _, ok := list.(*artifactv1alpha1.RulesfileList); ok {
					return fmt.Errorf("list error")
				}
				return nil
			},
		}).
		Build()
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cm", Namespace: testutil.TestNamespace}}
	reqs := r.findRulesfilesForConfigMap(context.Background(), cm)
	assert.Nil(t, reqs)
}

func TestFindRulesfilesForPlugin(t *testing.T) {
	const pluginName = "my-plugin"
	rf := newTestRulesfile(func(r *artifactv1alpha1.Rulesfile) {
		r.Status.ArtifactMeta = &commonv1alpha1.ArtifactMeta{
			Dependencies: []commonv1alpha1.ArtifactMetaDependency{
				{Name: pluginName, Version: "0.1.0"},
			},
		}
	})
	plugin := &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Name: pluginName, Namespace: testutil.TestNamespace},
	}
	r := newTestReconcilerWithPluginIndex(t, rf, plugin)

	reqs := r.findRulesfilesForPlugin(context.Background(), plugin)
	require.Len(t, reqs, 1)
	assert.Equal(t, testRulesfileName, reqs[0].Name)
}

func TestFindRulesfilesForPlugin_NoMatch(t *testing.T) {
	rf := newTestRulesfile() // no ArtifactMeta → not indexed
	plugin := &artifactv1alpha1.Plugin{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-plugin", Namespace: testutil.TestNamespace},
	}
	r := newTestReconcilerWithPluginIndex(t, rf, plugin)

	reqs := r.findRulesfilesForPlugin(context.Background(), plugin)
	assert.Empty(t, reqs)
}

func TestFindRulesfilesForPlugin_ListError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			List: func(_ context.Context, _ client.WithWatch, list client.ObjectList, _ ...client.ListOption) error {
				if _, ok := list.(*artifactv1alpha1.RulesfileList); ok {
					return fmt.Errorf("list error")
				}
				return nil
			},
		}).
		WithIndex(&artifactv1alpha1.Rulesfile{}, index.PluginOnRulesfile, index.RulesfileByPluginDependency).
		Build()
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
	plugin := &artifactv1alpha1.Plugin{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: testutil.TestNamespace}}
	reqs := r.findRulesfilesForPlugin(context.Background(), plugin)
	assert.Nil(t, reqs)
}

// ── Reconcile error-path coverage ───────────────────────────────────────────

func TestReconcile_EnsureInUseFinalizerError(t *testing.T) {
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	rf := newTestRulesfile()
	node := newTestNode()
	rfNode := testutil.NewReportingArtifactNode("Rulesfile", testRulesfileName)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(rf, node, rfNode, testutil.NewTestFalco(), testutil.NewRunningFalcoPod()).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(_ context.Context, _ client.WithWatch, _ client.Object, _ client.Patch, _ ...client.PatchOption) error {
				return fmt.Errorf("patch failed")
			},
		}).
		Build()
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), nil)
	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.Error(t, err)
}

func TestReconcile_SourceErrorInvalidatesObservedGeneration(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "my-rules-cm", Namespace: testutil.TestNamespace},
		Data: map[string]string{
			commonv1alpha1.ConfigMapRulesKey: `- required_engine_version: 15`,
		},
	}
	rf := newTestRulesfile(withRulesfileConfigMapRef(cm.Name))
	rf.Generation = 7
	r, cl := newTestReconciler(t, rf, cm)

	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.NoError(t, err)
	ready := &artifactv1alpha1.Rulesfile{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(rf), ready))
	require.Equal(t, rf.Generation, ready.Status.ObservedGeneration)
	require.NotNil(t, ready.Status.ArtifactMeta)
	previousMeta := ready.Status.ArtifactMeta.DeepCopy()
	previousSourcesHash := ready.Status.ArtifactMetaSourcesHash

	updatedCM := &corev1.ConfigMap{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(cm), updatedCM))
	updatedCM.Data[commonv1alpha1.ConfigMapRulesKey] = "{invalid"
	require.NoError(t, cl.Update(context.Background(), updatedCM))

	_, err = r.Reconcile(context.Background(), testutil.Request(testRulesfileName))
	require.Error(t, err)

	got := &artifactv1alpha1.Rulesfile{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(rf), got))
	assert.Equal(t, previousMeta, got.Status.ArtifactMeta,
		"a failed rebuild must retain the last complete aggregate for diagnosis")
	assert.Equal(t, previousSourcesHash, got.Status.ArtifactMetaSourcesHash)
	assert.Zero(t, got.Status.ObservedGeneration,
		"a source failure must invalidate readiness even when the Rulesfile generation did not change")
	condition := apimeta.FindStatusCondition(got.Status.Conditions, commonv1alpha1.ConditionProgrammed.String())
	require.NotNil(t, condition)
	assert.Equal(t, metav1.ConditionFalse, condition.Status)
	assert.Equal(t, artifact.ReasonProgramFailed, condition.Reason)
	assert.Contains(t, condition.Message, "Failed to compute artifact metadata")
}

// ── fetchAndCacheArtifactMeta additional paths ───────────────────────────────

func TestFetchAndCacheArtifactMeta_OCIWithDependencies(t *testing.T) {
	// FetchConfig returns a dependency with an alternative.
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{
			Dependencies: []puller.ArtifactDependency{
				{
					Name:    "cloudtrail",
					Version: "0.9.0",
					Alternatives: []puller.Dependency{
						{Name: "k8saudit", Version: "0.7.0"},
					},
				},
			},
		},
		ConfigDigest: testRulesfileDigest,
	}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	err := r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	require.NotNil(t, rf.Status.ArtifactMeta)
	require.Len(t, rf.Status.ArtifactMeta.Dependencies, 1)
	require.Len(t, rf.Status.ArtifactMeta.Dependencies[0].Alternatives, 1)
	assert.Equal(t, "k8saudit", rf.Status.ArtifactMeta.Dependencies[0].Alternatives[0].Name)
}

func TestFetchAndCacheArtifactMeta_OCICacheHitIgnoresDigest(t *testing.T) {
	// Spec hash matches even though the stored digest is stale, so the cache is still a hit.
	// Picking up a new image pushed to the same tag requires an explicit spec change.
	mockPuller := &pullerfake.MockOCIPuller{}
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)

	specHash, err := artifact.ComputeOCIArtifactSpecHash(rf.Spec.OCIArtifact)
	require.NoError(t, err)
	rf.Status.ArtifactMeta = &commonv1alpha1.ArtifactMeta{
		SpecHash: specHash,
		Digest:   "sha256:old",
	}
	sources, err := artifact.ResolveRulesfileSources(t.Context(), &artifact.Fetcher{K8sClient: r.Client}, rf)
	require.NoError(t, err)
	rf.Status.ArtifactMetaSourcesHash, err = sources.Hash()
	require.NoError(t, err)

	err = r.fetchAndCacheArtifactMeta(context.Background(), rf)
	require.NoError(t, err)
	assert.Empty(t, mockPuller.FetchConfigCalls, "unchanged complete source snapshot must skip FetchConfig regardless of digest")
	assert.Equal(t, "sha256:old", rf.Status.ArtifactMeta.Digest, "stale digest must not be updated on cache hit")
}

// ── appendYAMLRequirements plugin-version paths ──────────────────────────────

func TestAppendYAMLRequirements_PluginVersions(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	content := []byte("- required_plugin_versions:\n  - name: cloudtrail\n    version: \"0.9.0\"")
	require.NoError(t, appendYAMLRequirements(meta, content))
	require.Len(t, meta.Dependencies, 1)
	assert.Equal(t, "cloudtrail", meta.Dependencies[0].Name)
	assert.Equal(t, "0.9.0", meta.Dependencies[0].Version)
	assert.Empty(t, meta.Dependencies[0].Alternatives)
}

func TestAppendYAMLRequirements_PluginVersionsWithAlternatives(t *testing.T) {
	meta := &commonv1alpha1.ArtifactMeta{}
	content := []byte("- required_plugin_versions:\n  - name: cloudtrail\n    version: \"0.9.0\"\n" +
		"    alternatives:\n      - name: k8saudit\n        version: \"0.7.0\"")
	require.NoError(t, appendYAMLRequirements(meta, content))
	require.Len(t, meta.Dependencies, 1)
	assert.Equal(t, "cloudtrail", meta.Dependencies[0].Name)
	require.Len(t, meta.Dependencies[0].Alternatives, 1)
	assert.Equal(t, "k8saudit", meta.Dependencies[0].Alternatives[0].Name)
	assert.Equal(t, "0.7.0", meta.Dependencies[0].Alternatives[0].Version)
}

// ── HandleDeletion error path ────────────────────────────────────────────────

// newTestReconcilerWithCacheAndPuller creates a RulesfileAggregatorReconciler with a real,
// loaded artifact Cache rooted at cacheDir, and an injected mock OCI puller.
func newTestReconcilerWithCacheAndPuller(
	t *testing.T, mockPuller puller.Puller, cacheDir string, objs ...client.Object,
) *RulesfileAggregatorReconciler {
	t.Helper()
	s := testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme)
	cl := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(objs...).
		WithStatusSubresource(&artifactv1alpha1.Rulesfile{}).
		Build()
	// Zero grace period: a dereferenced blob is removed from disk immediately.
	cache := artifactcache.NewCache(cacheDir, artifactcache.WithEvictionGracePeriod(0))
	require.NoError(t, cache.Load())
	r := NewRulesfileAggregatorReconciler(cl, s, events.NewFakeRecorder(100), cache)
	r.ociPuller = mockPuller
	return r
}

func TestFetchAndCacheBinary_NoCache(t *testing.T) {
	// A nil cache disables caching; fetchAndCacheBlob returns immediately.
	rf := newTestRulesfile(withRulesfileOCI())
	r, _ := newTestReconciler(t, rf) // cache = nil
	err := r.fetchAndCacheBlob(context.Background(), rf)
	require.NoError(t, err)
}

func TestFetchAndCacheBinary_NoOCIArtifact(t *testing.T) {
	// Non-OCI source (ConfigMap ref) → noop regardless of cacheDir.
	rf := newTestRulesfile(withRulesfileConfigMapRef("my-cm"))
	cacheDir := t.TempDir()
	r := newTestReconcilerWithCacheAndPuller(t, nil, cacheDir, rf)
	err := r.fetchAndCacheBlob(context.Background(), rf)
	require.NoError(t, err)
}

func TestFetchAndCacheBinary_FastPath(t *testing.T) {
	// This CR's cache entry already points at the blob for the known digest: no registry
	// call needed.
	cacheDir := t.TempDir()
	rf := newTestRulesfile(withRulesfileOCI())
	mockPuller := &pullerfake.MockOCIPuller{} // must not be called
	r := newTestReconcilerWithCacheAndPuller(t, mockPuller, cacheDir, rf)

	ref := artifact.ResolveReference(rf.Spec.OCIArtifact)
	const digest = testRulesfileDigest
	blobPath := artifactcache.BlobPath(cacheDir, string(artifact.KindRulesfile), ref, digest, "", "")
	require.NoError(t, cachefake.WriteBlob(blobPath, []byte("rule content"), 0o644))
	require.NoError(t, cachefake.Reference(r.cache, string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "", blobPath))

	rf.Status.ArtifactMeta = &commonv1alpha1.ArtifactMeta{Digest: digest}

	require.NoError(t, r.fetchAndCacheBlob(context.Background(), rf))

	assert.Empty(t, mockPuller.ResolveDigestCalls)
	assert.Empty(t, mockPuller.PullCalls)

	idx, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	require.True(t, ok)
	assert.Equal(t, blobPath, idx)
}

func TestFetchAndCacheBinary_SlowPath(t *testing.T) {
	// Blob is missing: EnsureBlob pulls from registry and writes the index.
	cacheDir := t.TempDir()
	rf := newTestRulesfile(withRulesfileOCI())

	tarGz := testio.TarGz(testio.TarEntry{Name: "rules.yml", Body: "- rule: test"})

	mockPuller := &pullerfake.MockOCIPuller{
		ResolveDigestResult: testRulesfileDigest,
		Result:              &puller.RegistryResult{RootDigest: testRulesfileDigest, Type: puller.Rulesfile},
		LayerContent:        tarGz,
	}
	r := newTestReconcilerWithCacheAndPuller(t, mockPuller, cacheDir, rf)

	require.NoError(t, r.fetchAndCacheBlob(context.Background(), rf))

	assert.Len(t, mockPuller.PullCalls, 1)

	_, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	require.True(t, ok)
}

func TestFetchAndCacheBinary_PullError(t *testing.T) {
	cacheDir := t.TempDir()
	rf := newTestRulesfile(withRulesfileOCI())
	mockPuller := &pullerfake.MockOCIPuller{
		ResolveDigestResult: testRulesfileDigest,
		PullErr:             fmt.Errorf("registry down"),
	}
	r := newTestReconcilerWithCacheAndPuller(t, mockPuller, cacheDir, rf)

	err := r.fetchAndCacheBlob(context.Background(), rf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registry down")
}

// The requirements are read from the rulesfile, which then cannot be served: the reconcile fails.
func TestReconcile_FetchAndCacheBinaryError(t *testing.T) {
	rf := newTestRulesfile(withRulesfileOCI())
	mockPuller := &pullerfake.MockOCIPuller{ConfigResult: &puller.ArtifactConfig{}, ConfigDigest: testRulesfileDigest}
	cacheDir := t.TempDir()
	r := newTestReconcilerWithCacheAndPuller(t, mockPuller, cacheDir, rf, newTestNode())
	// The index cannot be written, so the reference to the blob cannot be recorded.
	require.NoError(t, os.Mkdir(filepath.Join(cacheDir, "index.json.tmp"), 0o750))

	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))

	require.ErrorContains(t, err, "cache rulesfile blob")
	assert.Len(t, mockPuller.PulledRefs(), 1)
}

// A reconcile reads the rulesfile for its requirements and serves it, with one pull.
func TestReconcile_PullsTheRulesfileOnce(t *testing.T) {
	rf := newTestRulesfile(withRulesfileOCI())
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{},
		ConfigDigest: testRulesfileDigest,
		RulesContent: []byte("- required_engine_version: 15\n"),
	}
	r := newTestReconcilerWithCacheAndPuller(t, mockPuller, t.TempDir(), rf, newTestNode())

	_, err := r.Reconcile(context.Background(), testutil.Request(testRulesfileName))

	require.NoError(t, err)
	assert.Len(t, mockPuller.PulledRefs(), 1)
	_, ok := r.cache.Lookup(string(artifact.KindRulesfile), testutil.TestNamespace, testRulesfileName, "")
	assert.True(t, ok)
}

type referenceConfigPuller struct {
	*pullerfake.MockOCIPuller
	fetchConfig func(string) (*puller.ArtifactConfig, string, error)
}

func (p *referenceConfigPuller) FetchConfig(
	_ context.Context, ref string, _ auth.CredentialFunc, _ *puller.RegistryOptions,
) (*puller.ArtifactConfig, string, error) {
	p.FetchConfigCalls = append(p.FetchConfigCalls, ref)
	return p.fetchConfig(ref)
}

func TestFetchAndCacheArtifactMeta_LocalChangesKeepResolvedDigest(t *testing.T) {
	const newDigest = testNextRulesfileDigest
	ctx := context.Background()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "rules", Namespace: testutil.TestNamespace},
		Data:       map[string]string{commonv1alpha1.ConfigMapRulesKey: "- required_engine_version: 15"},
	}
	rf := newTestRulesfile(withRulesfileOCI(), withRulesfileConfigMapRef(cm.Name))
	rf.Spec.OCIArtifact.Image.Repository = testRulesfileRepository
	originalOCI := rf.Spec.OCIArtifact.DeepCopy()
	tagRef := artifact.ResolveReference(originalOCI)
	pinnedRef := "ghcr.io/test/rulesfile@" + testRulesfileDigest
	oldConfig := &puller.ArtifactConfig{Dependencies: []puller.ArtifactDependency{{Name: "container", Version: "1.0.0"}}}
	newConfig := &puller.ArtifactConfig{Dependencies: []puller.ArtifactDependency{{Name: "different-plugin", Version: "2.0.0"}}}
	tagMoved := false
	mockPuller := &referenceConfigPuller{
		MockOCIPuller: &pullerfake.MockOCIPuller{},
		fetchConfig: func(ref string) (*puller.ArtifactConfig, string, error) {
			switch ref {
			case pinnedRef:
				return oldConfig, testRulesfileDigest, nil
			case tagRef:
				if !tagMoved {
					return oldConfig, testRulesfileDigest, nil
				}
				return newConfig, newDigest, nil
			case "ghcr.io/test/rulesfile:v2":
				return newConfig, newDigest, nil
			default:
				return nil, "", fmt.Errorf("unexpected reference %q", ref)
			}
		},
	}
	r, cl := newTestReconcilerWithPuller(t, mockPuller, rf, cm)
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	originalSpecHash := rf.Status.ArtifactMeta.SpecHash
	require.Equal(t, testRulesfileDigest, rf.Status.ArtifactMeta.Digest)
	require.Equal(t, []string{tagRef}, mockPuller.FetchConfigCalls)

	// Moving the registry tag alone must not cause a new resolution.
	tagMoved = true
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	require.Len(t, mockPuller.FetchConfigCalls, 1)

	for _, change := range []string{"configmap", "inline", "remove local sources"} {
		t.Run(change, func(t *testing.T) {
			previousSourcesHash := rf.Status.ArtifactMetaSourcesHash
			switch change {
			case "configmap":
				updated := &corev1.ConfigMap{}
				require.NoError(t, cl.Get(ctx, client.ObjectKeyFromObject(cm), updated))
				updated.Data[commonv1alpha1.ConfigMapRulesKey] = testEngine22Rules
				require.NoError(t, cl.Update(ctx, updated))
			case "inline":
				rf.Spec.InlineRules = &apiextensionsv1.JSON{Raw: []byte(`- required_engine_version: "0.30.0"`)}
			case "remove local sources":
				rf.Spec.ConfigMapRef = nil
				rf.Spec.InlineRules = nil
			}
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			require.Equal(t, testRulesfileDigest, rf.Status.ArtifactMeta.Digest, "local source changes must not move the OCI tag")
			require.Equal(t, originalSpecHash, rf.Status.ArtifactMeta.SpecHash)
			require.Equal(t, originalOCI, rf.Spec.OCIArtifact, "pinning must not mutate the requested spec")
			require.NotEqual(t, previousSourcesHash, rf.Status.ArtifactMetaSourcesHash)
			require.Equal(t, pinnedRef, mockPuller.FetchConfigCalls[len(mockPuller.FetchConfigCalls)-1])
			require.Equal(t, pinnedRef, mockPuller.PulledRefs()[len(mockPuller.PulledRefs())-1])
			require.Equal(t, []commonv1alpha1.ArtifactMetaDependency{{Name: "container", Version: "1.0.0"}}, rf.Status.ArtifactMeta.Dependencies)
			var wantRequirements []commonv1alpha1.ArtifactMetaRequirement
			if rf.Spec.ConfigMapRef != nil {
				wantRequirements = append(wantRequirements, commonv1alpha1.ArtifactMetaRequirement{Name: "engine_version", Version: "22"})
			}
			if rf.Spec.InlineRules != nil {
				wantRequirements = append(wantRequirements, commonv1alpha1.ArtifactMetaRequirement{Name: "engine_version_semver", Version: "0.30.0"})
			}
			require.ElementsMatch(t, wantRequirements, rf.Status.ArtifactMeta.Requirements, "local metadata must still be rebuilt completely")
		})
	}
	// An explicit OCI spec change is allowed to resolve a new revision.
	rf.Spec.OCIArtifact.Image.Tag = "v2"
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	require.Equal(t, newDigest, rf.Status.ArtifactMeta.Digest)
	require.NotEqual(t, originalSpecHash, rf.Status.ArtifactMeta.SpecHash)
	require.Equal(t, "ghcr.io/test/rulesfile:v2", mockPuller.FetchConfigCalls[len(mockPuller.FetchConfigCalls)-1])

	// A recreated CR has no previous metadata, even if its name and OCI spec are identical.
	recreated := newTestRulesfile(withRulesfileOCI())
	recreated.UID = "replacement"
	recreated.Spec.OCIArtifact = originalOCI.DeepCopy()
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, recreated))
	require.Equal(t, newDigest, recreated.Status.ArtifactMeta.Digest)
	require.Equal(t, originalSpecHash, recreated.Status.ArtifactMeta.SpecHash)
	require.Equal(t, tagRef, mockPuller.FetchConfigCalls[len(mockPuller.FetchConfigCalls)-1])
	require.Equal(t, "ghcr.io/test/rulesfile@"+newDigest, mockPuller.PulledRefs()[len(mockPuller.PulledRefs())-1])
}

func TestFetchAndCacheArtifactMeta_PinnedFetchFailurePreservesAggregate(t *testing.T) {
	for _, tc := range []struct {
		name         string
		fail         func(*pullerfake.MockOCIPuller)
		wantErr      string
		contentCalls int
	}{
		{
			name:         "config unavailable",
			fail:         func(p *pullerfake.MockOCIPuller) { p.FetchConfigErr = fmt.Errorf("manifest unavailable") },
			wantErr:      "manifest unavailable",
			contentCalls: 1,
		},
		{
			name: "unexpected digest",
			fail: func(p *pullerfake.MockOCIPuller) {
				p.ConfigDigest = testNextRulesfileDigest
			},
			wantErr:      "does not match expected digest",
			contentCalls: 1,
		},
		{
			name:         "content unavailable",
			fail:         func(p *pullerfake.MockOCIPuller) { p.PullErr = fmt.Errorf("content unavailable") },
			wantErr:      "content unavailable",
			contentCalls: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			rf := newTestRulesfile(withRulesfileOCI(), withInlineRules("- required_engine_version: 15"))
			rf.Spec.OCIArtifact.Image.Repository = testRulesfileRepository
			mockPuller := &pullerfake.MockOCIPuller{
				ConfigResult: &puller.ArtifactConfig{Dependencies: []puller.ArtifactDependency{{Name: "container", Version: "1.0.0"}}},
				ConfigDigest: testRulesfileDigest,
			}
			r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			previousMeta := rf.Status.ArtifactMeta.DeepCopy()
			previousHash := rf.Status.ArtifactMetaSourcesHash

			rf.Spec.InlineRules.Raw = []byte(testEngine22Rules)
			tc.fail(mockPuller)
			require.ErrorContains(t, r.fetchAndCacheArtifactMeta(ctx, rf), tc.wantErr)
			require.Equal(t, previousMeta, rf.Status.ArtifactMeta, "a failed pinned fetch must not replace the last complete aggregate")
			require.Equal(t, previousHash, rf.Status.ArtifactMetaSourcesHash)
			pinnedRef := "ghcr.io/test/rulesfile@" + testRulesfileDigest
			require.Equal(t, []string{artifact.ResolveReference(rf.Spec.OCIArtifact), pinnedRef}, mockPuller.FetchConfigCalls,
				"a failed pinned fetch must not fall back to the tag")
			require.Len(t, mockPuller.PulledRefs(), tc.contentCalls)
			for _, ref := range mockPuller.PulledRefs() {
				require.Equal(t, pinnedRef, ref)
			}

			// A later successful retry applies the local change at the same OCI revision.
			mockPuller.FetchConfigErr = nil
			mockPuller.PullErr = nil
			mockPuller.ConfigDigest = testRulesfileDigest
			require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
			require.Equal(t, testRulesfileDigest, rf.Status.ArtifactMeta.Digest)
			require.Equal(t, previousMeta.Dependencies, rf.Status.ArtifactMeta.Dependencies)
			require.Equal(t, []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "22"}}, rf.Status.ArtifactMeta.Requirements)
			require.NotEqual(t, previousHash, rf.Status.ArtifactMetaSourcesHash)
			require.Equal(t, pinnedRef, mockPuller.FetchConfigCalls[len(mockPuller.FetchConfigCalls)-1])
			require.Equal(t, pinnedRef, mockPuller.PulledRefs()[len(mockPuller.PulledRefs())-1])
		})
	}
}

func TestFetchAndCacheArtifactMeta_RemovingAndReaddingOCIResolvesAgain(t *testing.T) {
	ctx := context.Background()
	rf := newTestRulesfile(withRulesfileOCI(), withInlineRules(testEngine22Rules))
	mockPuller := &pullerfake.MockOCIPuller{
		ConfigResult: &puller.ArtifactConfig{Dependencies: []puller.ArtifactDependency{{Name: "container", Version: "1.0.0"}}},
		ConfigDigest: testRulesfileDigest,
	}
	r, _ := newTestReconcilerWithPuller(t, mockPuller, rf)
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	oci := rf.Spec.OCIArtifact.DeepCopy()
	rf.Spec.OCIArtifact = nil
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	require.Empty(t, rf.Status.ArtifactMeta.Digest)
	require.Empty(t, rf.Status.ArtifactMeta.SpecHash)
	require.Empty(t, rf.Status.ArtifactMeta.Dependencies)
	require.Equal(t, []commonv1alpha1.ArtifactMetaRequirement{{Name: "engine_version", Version: "22"}}, rf.Status.ArtifactMeta.Requirements)
	require.Len(t, mockPuller.FetchConfigCalls, 1)

	mockPuller.ConfigDigest = testNextRulesfileDigest
	rf.Spec.OCIArtifact = oci
	require.NoError(t, r.fetchAndCacheArtifactMeta(ctx, rf))
	require.Equal(t, mockPuller.ConfigDigest, rf.Status.ArtifactMeta.Digest)
	require.Equal(t, []string{artifact.ResolveReference(oci), artifact.ResolveReference(oci)}, mockPuller.FetchConfigCalls,
		"re-adding an OCI source is a new resolution, not reuse of removed metadata")
}

const newUID = "new-uid"

func TestReconcile_AggregatesFromTheArtifactNode(t *testing.T) {
	const uid = "rulesfile-uid"
	programmed := func(status metav1.ConditionStatus) []metav1.Condition {
		return []metav1.Condition{{Type: "Programmed", Status: status, Reason: "Programmed", ObservedGeneration: 1}}
	}

	for name, tc := range map[string]struct {
		conditions     []metav1.Condition
		wantProgrammed bool
	}{
		"the node reports programmed":   {programmed(metav1.ConditionTrue), true},
		"the node reports failure":      {programmed(metav1.ConditionFalse), false},
		"the node has not reported yet": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			rf := newTestRulesfile(func(r *artifactv1alpha1.Rulesfile) { r.Generation, r.UID = 1, uid })
			node := testutil.NewReportingArtifactNode("Rulesfile", testRulesfileName, func(n *artifactv1alpha1.ArtifactNode) {
				n.Status.Artifacts[0].UID = uid
				n.Status.Artifacts[0].Conditions = tc.conditions
			})
			r, cl := newTestReconciler(t, rf, newTestNode(), testutil.NewTestFalco(), testutil.NewRunningFalcoPod(), node)

			_, err := r.Reconcile(t.Context(), testutil.Request(rf.Name))
			require.NoError(t, err)

			require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(rf), rf))
			assert.Equal(t, tc.wantProgrammed, apimeta.IsStatusConditionTrue(rf.Status.Conditions, "Programmed"))
		})
	}
}

func TestReconcile_APreviousIncarnationsEntryIsNotCreditedToTheNewRulesfile(t *testing.T) {
	rf := newTestRulesfile(func(r *artifactv1alpha1.Rulesfile) { r.Generation, r.UID = 1, newUID })
	node := testutil.NewReportingArtifactNode("Rulesfile", testRulesfileName, func(n *artifactv1alpha1.ArtifactNode) {
		n.Spec.Artifacts[0].UID = newUID
		n.Status.Artifacts[0].UID = "old-uid"
		n.Status.Artifacts[0].Conditions = []metav1.Condition{
			{Type: "Programmed", Status: metav1.ConditionTrue, Reason: "Programmed", ObservedGeneration: 1},
		}
	})
	r, cl := newTestReconciler(t, rf, newTestNode(), testutil.NewTestFalco(), testutil.NewRunningFalcoPod(), node)

	_, err := r.Reconcile(t.Context(), testutil.Request(rf.Name))
	require.NoError(t, err)

	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(rf), rf))
	assert.False(t, apimeta.IsStatusConditionTrue(rf.Status.Conditions, "Programmed"),
		"the deleted rulesfile's success must not make its replacement look programmed")
}

func TestReconcile_DeletionWaitsForNodeCleanup(t *testing.T) {
	rf := newTestRulesfile(func(r *artifactv1alpha1.Rulesfile) {
		r.Finalizers = []string{controllerhelper.NodeObjectsInUseFinalizer}
	})
	artifactNode := testutil.NewTestArtifactNode()
	artifactNode.Spec.Artifacts = []artifactv1alpha1.NodeArtifactRef{{Kind: "Rulesfile", Name: rf.Name}}
	r, cl := newTestReconciler(t, rf, artifactNode)
	require.NoError(t, cl.Delete(t.Context(), rf))

	_, err := r.Reconcile(t.Context(), testutil.Request(rf.Name))
	require.NoError(t, err)
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(rf), rf))
	assert.Contains(t, rf.Finalizers, controllerhelper.NodeObjectsInUseFinalizer,
		"a node's spec still lists the rulesfile, so its files may remain: the parent must stay")

	// The operator drops the assignment and the node has nothing left to report.
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(artifactNode), artifactNode))
	artifactNode.Spec.Artifacts = nil
	require.NoError(t, cl.Update(t.Context(), artifactNode))

	_, err = r.Reconcile(t.Context(), testutil.Request(rf.Name))
	require.NoError(t, err)
	err = cl.Get(t.Context(), client.ObjectKeyFromObject(rf), rf)
	assert.True(t, k8serrors.IsNotFound(err), "with every node clean the parent is released")
}

var errBoom = errors.New("boom")

func TestHandleDeletion_Errors(t *testing.T) {
	deleting := func() *artifactv1alpha1.Rulesfile {
		return newTestRulesfile(func(p *artifactv1alpha1.Rulesfile) {
			now := metav1.Now()
			p.DeletionTimestamp = &now
			p.Finalizers = []string{controllerhelper.NodeObjectsInUseFinalizer}
		})
	}
	tests := []struct {
		name  string
		funcs interceptor.Funcs
	}{
		{
			name: "the ArtifactNodes cannot be listed",
			funcs: interceptor.Funcs{List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
				return errBoom
			}},
		},
		{
			name: "the finalizer cannot be released",
			funcs: interceptor.Funcs{Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
				return errBoom
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rulesfile := deleting()
			r, cl := newTestReconciler(t, rulesfile)
			r.Client = interceptor.NewClient(cl.(client.WithWatch), tt.funcs)

			_, err := shared.HandleDeletion(t.Context(), r.aggregation(), rulesfile)

			require.ErrorIs(t, err, errBoom)
		})
	}
}

func TestSetupWithManager(t *testing.T) {
	r, _ := newTestReconciler(t)
	mgr := testutil.NewUnstartedManager(t, testutil.Scheme(t, artifactv1alpha1.AddToScheme, instancev1alpha1.AddToScheme))

	require.NoError(t, r.SetupWithManager(mgr))
}
