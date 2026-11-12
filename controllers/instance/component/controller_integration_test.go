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

package component

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/image"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

var (
	testEnv   *envtest.Environment
	k8sClient client.Client
)

func TestMain(m *testing.M) {
	ctrllog.SetLogger(zap.New(zap.WriteTo(os.Stderr), zap.UseDevMode(true)))

	if err := instancev1alpha1.AddToScheme(scheme.Scheme); err != nil {
		ctrllog.Log.Error(err, "Failed to add scheme")
		os.Exit(1)
	}

	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{testutil.CRDDirPath()},
		ErrorIfCRDPathMissing: true,
	}

	if dir := testutil.GetFirstFoundEnvTestBinaryDir(); dir != "" {
		testEnv.BinaryAssetsDirectory = dir
	}

	cfg, err := testEnv.Start()
	if err != nil {
		ctrllog.Log.Error(err, "Failed to start envtest")
		os.Exit(1)
	}

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
	if err != nil {
		ctrllog.Log.Error(err, "Failed to create client")
		os.Exit(1)
	}

	code := m.Run()

	if err := testEnv.Stop(); err != nil {
		ctrllog.Log.Error(err, "Failed to stop envtest")
	}

	os.Exit(code)
}

// newTestReconciler creates a new reconciler for integration tests.
func newTestReconciler() *Reconciler {
	return NewReconciler(k8sClient, k8sClient.Scheme(), events.NewFakeRecorder(100))
}

// createComponent creates a Component resource and registers cleanup to run after the test.
func createComponent(t *testing.T, ctx context.Context, comp *instancev1alpha1.Component) *instancev1alpha1.Component {
	t.Helper()

	err := k8sClient.Create(ctx, comp)
	require.NoError(t, err)

	t.Cleanup(func() {
		fetched := &instancev1alpha1.Component{}
		if err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched); err == nil {
			fetched.Finalizers = nil
			_ = k8sClient.Update(ctx, fetched)
			_ = k8sClient.Delete(ctx, fetched)
		}
	})

	return comp
}

// reconcileN runs reconciliation N times.
func reconcileN(t *testing.T, ctx context.Context, reconciler *Reconciler, name string, n int) {
	t.Helper()
	for range n {
		_, err := reconciler.Reconcile(ctx, reconcile.Request{
			NamespacedName: types.NamespacedName{Name: name, Namespace: testutil.TestNamespace},
		})
		require.NoError(t, err)
	}
}

// TestReconcile_NonExistent verifies that reconciling a non-existent resource returns no error.
func TestReconcile_NonExistent(t *testing.T) {
	ctx := context.Background()
	reconciler := newTestReconciler()

	result, err := reconciler.Reconcile(ctx, reconcile.Request{
		NamespacedName: types.NamespacedName{Name: "non-existent", Namespace: testutil.TestNamespace},
	})
	require.NoError(t, err)
	assert.Zero(t, result.RequeueAfter, "should not requeue for non-existent resource")
}

// TestReconcile_FullReconciliation verifies that all sub-resources are created after a full reconciliation.
func TestReconcile_FullReconciliation(t *testing.T) {
	ctx := context.Background()
	defs := resources.MetacollectorDefaults
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-full",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 5)

	// Verify ServiceAccount.
	sa := &corev1.ServiceAccount{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, sa)
	require.NoError(t, err)
	assert.Equal(t, comp.Name, sa.Name)
	require.Len(t, sa.OwnerReferences, 1)
	assert.Equal(t, "Component", sa.OwnerReferences[0].Kind)

	// Verify ClusterRole.
	uniqueName := resources.GenerateUniqueName(comp.Name, testutil.TestNamespace)
	cr := &rbacv1.ClusterRole{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, cr)
	require.NoError(t, err)
	assert.NotEmpty(t, cr.Rules)

	// Verify ClusterRoleBinding.
	crb := &rbacv1.ClusterRoleBinding{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, crb)
	require.NoError(t, err)
	require.Len(t, crb.Subjects, 1)
	assert.Equal(t, comp.Name, crb.Subjects[0].Name)

	// Verify Service with 3 ports (metrics, health-probe, broker-grpc).
	svc := &corev1.Service{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, svc)
	require.NoError(t, err)
	require.Len(t, svc.Spec.Ports, 3)
	portNames := make(map[string]int32)
	for _, p := range svc.Spec.Ports {
		portNames[p.Name] = p.Port
	}
	assert.Equal(t, int32(8080), portNames["metrics"])
	assert.Equal(t, int32(8081), portNames["health-probe"])
	assert.Equal(t, int32(45000), portNames["broker-grpc"])

	// Verify Deployment.
	dep := &appsv1.Deployment{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, dep)
	require.NoError(t, err)
	require.NotEmpty(t, dep.Spec.Template.Spec.Containers)
	assert.Contains(t, dep.Spec.Template.Spec.Containers[0].Image, image.Metacollector)
	require.Len(t, dep.OwnerReferences, 1)
	assert.Equal(t, "Component", dep.OwnerReferences[0].Kind)

	// Verify finalizer is present.
	fetched := &instancev1alpha1.Component{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	require.NoError(t, err)
	assert.Contains(t, fetched.Finalizers, finalizer)

	// Verify status is persisted.
	testutil.RequireCondition(t, fetched.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionTrue, instance.ReasonResourceUpToDate)
	assert.Equal(t, int32(1), fetched.Status.DesiredReplicas)

	// Verify defaults were used (sanity check).
	assert.Equal(t, defs.ContainerName, dep.Spec.Template.Spec.Containers[0].Name)
}

// TestReconcile_Deletion verifies that deletion removes cluster-scoped resources and the finalizer.
func TestReconcile_Deletion(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-delete",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 3)

	// Verify finalizer and ClusterRole/CRB exist.
	fetched := &instancev1alpha1.Component{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	require.NoError(t, err)
	assert.Contains(t, fetched.Finalizers, finalizer)

	uniqueName := resources.GenerateUniqueName(comp.Name, testutil.TestNamespace)
	cr := &rbacv1.ClusterRole{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, cr))
	crb := &rbacv1.ClusterRoleBinding{}
	require.NoError(t, k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, crb))

	// Delete Component.
	err = k8sClient.Delete(ctx, fetched)
	require.NoError(t, err)

	// Reconcile deletion.
	reconcileN(t, ctx, reconciler, comp.Name, 1)

	// Verify Component deleted.
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	assert.True(t, errors.IsNotFound(err), "Component should be deleted after finalizer removal")

	// Verify ClusterRole deleted.
	err = k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, cr)
	assert.True(t, errors.IsNotFound(err), "ClusterRole should be deleted")

	// Verify ClusterRoleBinding deleted.
	err = k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, crb)
	assert.True(t, errors.IsNotFound(err), "ClusterRoleBinding should be deleted")
}

// TestReconcile_UpdateDeployment verifies that updating the spec propagates changes to the Deployment.
func TestReconcile_UpdateDeployment(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-update",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
			Replicas:  new(int32(1)),
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 5)

	// Verify initial replicas.
	dep := &appsv1.Deployment{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, dep)
	require.NoError(t, err)
	require.NotNil(t, dep.Spec.Replicas)
	assert.Equal(t, int32(1), *dep.Spec.Replicas)

	// Update Component replicas to 3.
	fetched := &instancev1alpha1.Component{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	require.NoError(t, err)

	newReplicas := int32(3)
	fetched.Spec.Replicas = &newReplicas
	err = k8sClient.Update(ctx, fetched)
	require.NoError(t, err)

	// Reconcile after update.
	reconcileN(t, ctx, reconciler, comp.Name, 1)

	// Verify Deployment was updated.
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, dep)
	require.NoError(t, err)
	require.NotNil(t, dep.Spec.Replicas)
	assert.Equal(t, int32(3), *dep.Spec.Replicas)
}

// TestReconcile_DefaultReplicas verifies that a Component without spec.replicas runs the default
// replicas of its type, and goes back to them when spec.replicas is removed.
func TestReconcile_DefaultReplicas(t *testing.T) {
	tests := []struct {
		name          string
		componentType instancev1alpha1.ComponentType
		defs          *resources.InstanceDefaults
	}{
		{name: "test-default-replicas-mc", componentType: instancev1alpha1.ComponentTypeMetacollector, defs: resources.MetacollectorDefaults},
		{name: "test-default-replicas-sk", componentType: instancev1alpha1.ComponentTypeFalcosidekick, defs: resources.FalcosidekickDefaults},
		{name: "test-default-replicas-ui", componentType: instancev1alpha1.ComponentTypeFalcosidekickUI, defs: resources.FalcosidekickUIDefaults},
	}

	for _, tt := range tests {
		t.Run(string(tt.componentType), func(t *testing.T) {
			ctx := context.Background()
			key := types.NamespacedName{Name: tt.name, Namespace: testutil.TestNamespace}
			comp := createComponent(t, ctx, &instancev1alpha1.Component{
				ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace},
				Spec: instancev1alpha1.ComponentSpec{
					Component: instancev1alpha1.ComponentInfo{Type: tt.componentType},
				},
			})
			require.NotNil(t, tt.defs.Replicas)
			wantReplicas := *tt.defs.Replicas

			reconciler := newTestReconciler()
			reconcileN(t, ctx, reconciler, comp.Name, 3)

			fetched := &instancev1alpha1.Component{}
			require.NoError(t, k8sClient.Get(ctx, key, fetched))
			assert.Nil(t, fetched.Spec.Replicas, "spec.replicas should remain nil, defaults are resolved at runtime")
			assert.Equal(t, wantReplicas, fetched.Status.DesiredReplicas)

			dep := &appsv1.Deployment{}
			require.NoError(t, k8sClient.Get(ctx, key, dep))
			require.NotNil(t, dep.Spec.Replicas)
			assert.Equal(t, wantReplicas, *dep.Spec.Replicas)

			// Set replicas explicitly, then remove them again.
			fetched.Spec.Replicas = new(int32(3))
			require.NoError(t, k8sClient.Update(ctx, fetched))
			reconcileN(t, ctx, reconciler, comp.Name, 1)
			require.NoError(t, k8sClient.Get(ctx, key, dep))
			require.NotNil(t, dep.Spec.Replicas)
			assert.Equal(t, int32(3), *dep.Spec.Replicas)

			require.NoError(t, k8sClient.Get(ctx, key, fetched))
			fetched.Spec.Replicas = nil
			require.NoError(t, k8sClient.Update(ctx, fetched))
			reconcileN(t, ctx, reconciler, comp.Name, 1)
			require.NoError(t, k8sClient.Get(ctx, key, dep))
			require.NotNil(t, dep.Spec.Replicas)
			assert.Equal(t, wantReplicas, *dep.Spec.Replicas)
		})
	}
}

// TestReconcile_StatusPersisted verifies that status conditions are actually persisted to the API server.
func TestReconcile_StatusPersisted(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-status",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 5)

	// Re-fetch from API -- do NOT use the in-memory object.
	fetched := &instancev1alpha1.Component{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	require.NoError(t, err)

	// Verify Reconciled condition is persisted with status True.
	testutil.RequireCondition(t, fetched.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionTrue, instance.ReasonResourceUpToDate)

	// Verify Available condition is present (False/DeploymentUnavailable in envtest since pods don't actually become ready).
	testutil.RequireCondition(t, fetched.Status.Conditions,
		commonv1alpha1.ConditionAvailable.String(),
		metav1.ConditionFalse, instance.ReasonDeploymentUnavailable)

	// Verify DesiredReplicas is set.
	assert.Equal(t, int32(1), fetched.Status.DesiredReplicas)
}

func TestReconcile_UnchangedStatus(t *testing.T) {
	for _, cachedState := range []string{"current", "condition order", "transition time"} {
		t.Run(cachedState, func(t *testing.T) {
			ctx := context.Background()
			comp := createComponent(t, ctx, &instancev1alpha1.Component{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "test-status-noop-", Namespace: testutil.TestNamespace},
				Spec:       instancev1alpha1.ComponentSpec{Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector}},
			})
			key := client.ObjectKeyFromObject(comp)
			r := newTestReconciler()
			reconcileN(t, ctx, r, comp.Name, 4)
			current := &instancev1alpha1.Component{}
			require.NoError(t, k8sClient.Get(ctx, key, current))
			require.Len(t, current.Status.Conditions, 2)
			cached := current.DeepCopy()
			switch cachedState {
			case "condition order":
				slices.Reverse(cached.Status.Conditions)
			case "transition time":
				cached.Status.Conditions[0].LastTransitionTime = metav1.NewTime(cached.Status.Conditions[0].LastTransitionTime.Add(-time.Minute))
			}
			// Seed two real API versions; only the parent read lags behind the latest one.
			require.NoError(t, r.patchStatus(ctx, cached))
			require.NoError(t, k8sClient.Get(ctx, key, cached))
			require.NoError(t, r.patchStatus(ctx, current))
			require.NoError(t, k8sClient.Get(ctx, key, current))
			workload := &appsv1.Deployment{}
			require.NoError(t, k8sClient.Get(ctx, key, workload))
			workloadRV := workload.ResourceVersion
			cl, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: k8sClient.Scheme()})
			require.NoError(t, err)
			writes := 0
			r.Client = interceptor.NewClient(cl, interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if parent, ok := obj.(*instancev1alpha1.Component); ok {
						cached.DeepCopyInto(parent)
						return nil
					}
					return cl.Get(ctx, key, obj, opts...)
				},
				SubResourceApply: func(
					ctx context.Context, cl client.Client, subresource string,
					obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption,
				) error {
					writes++
					return cl.SubResource(subresource).Apply(ctx, obj, opts...)
				},
			})
			reconcileN(t, ctx, r, comp.Name, 3)
			assert.Zero(t, writes, "unchanged cached status must not be republished")
			got := &instancev1alpha1.Component{}
			require.NoError(t, k8sClient.Get(ctx, key, got))
			assert.Equal(t, current.Status, got.Status)
			assert.Equal(t, current.ResourceVersion, got.ResourceVersion)
			require.NoError(t, k8sClient.Get(ctx, key, workload))
			assert.Equal(t, workloadRV, workload.ResourceVersion)
		})
	}
}

func TestReconcile_StatusRecoveryAndRetry(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status metav1.ConditionStatus
	}{
		{name: "stale true", status: metav1.ConditionTrue},
		{name: "stale unknown", status: metav1.ConditionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			comp := createComponent(t, ctx, &instancev1alpha1.Component{
				ObjectMeta: metav1.ObjectMeta{GenerateName: "test-status-retry-", Namespace: testutil.TestNamespace},
				Spec:       instancev1alpha1.ComponentSpec{Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector}},
			})
			key := client.ObjectKeyFromObject(comp)
			r := newTestReconciler()
			reconcileN(t, ctx, r, comp.Name, 4)
			current := &instancev1alpha1.Component{}
			require.NoError(t, k8sClient.Get(ctx, key, current))
			condition := apimeta.FindStatusCondition(current.Status.Conditions, "Available")
			require.NotNil(t, condition)
			condition.Status = tc.status
			require.NoError(t, r.patchStatus(ctx, current))
			cl, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: k8sClient.Scheme()})
			require.NoError(t, err)
			applyFailure, fetchFailure := fmt.Errorf("injected status failure"), fmt.Errorf("injected availability failure")
			failApply, failFetch, writes := true, false, 0
			r.Client = interceptor.NewClient(cl, interceptor.Funcs{
				Get: func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*appsv1.Deployment); ok && failFetch {
						return fetchFailure
					}
					return cl.Get(ctx, key, obj, opts...)
				},
				SubResourceApply: func(
					ctx context.Context, cl client.Client, subresource string,
					obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption,
				) error {
					writes++
					if failApply {
						return applyFailure
					}
					return cl.SubResource(subresource).Apply(ctx, obj, opts...)
				},
			})
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			require.ErrorIs(t, err, applyFailure)
			require.NoError(t, k8sClient.Get(ctx, key, current))
			condition = apimeta.FindStatusCondition(current.Status.Conditions, "Available")
			require.NotNil(t, condition)
			require.Equal(t, tc.status, condition.Status)
			failApply = false
			reconcileN(t, ctx, r, comp.Name, 2)
			assert.Equal(t, 2, writes, "retry must publish the correction, then stop writing")
			require.NoError(t, k8sClient.Get(ctx, key, current))
			testutil.RequireCondition(t, current.Status.Conditions, "Available", metav1.ConditionFalse, instance.ReasonDeploymentUnavailable)
			failFetch = true
			for range 2 {
				_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				require.ErrorIs(t, err, fetchFailure, "an unchanged error status must not suppress the retry")
			}
			assert.Equal(t, 3, writes, "the repeated availability error needs only one status update")
			failFetch = false
			reconcileN(t, ctx, r, comp.Name, 2)
			assert.Equal(t, 4, writes)
			require.NoError(t, k8sClient.Get(ctx, key, current))
			testutil.RequireCondition(t, current.Status.Conditions, "Available", metav1.ConditionFalse, instance.ReasonDeploymentUnavailable)

			expected := current.Status.DeepCopy()
			current.Status = instancev1alpha1.ComponentStatus{}
			require.NoError(t, k8sClient.Status().Update(ctx, current))
			reconcileN(t, ctx, r, comp.Name, 2)
			assert.Equal(t, 5, writes, "missing status must be rebuilt, then stop writing")
			require.NoError(t, k8sClient.Get(ctx, key, current))
			assert.Equal(t, expected.Version, current.Status.Version)
			assert.Equal(t, expected.ResourceType, current.Status.ResourceType)
			assert.Equal(t, expected.DesiredReplicas, current.Status.DesiredReplicas)
			testutil.RequireCondition(t, current.Status.Conditions, "Reconciled", metav1.ConditionTrue, instance.ReasonResourceUpToDate)
			testutil.RequireCondition(t, current.Status.Conditions, "Available", metav1.ConditionFalse, instance.ReasonDeploymentUnavailable)
		})
	}
}

// TestReconcile_StatusInfo verifies that status.version and status.resourceType are set after reconciliation.
func TestReconcile_StatusInfo(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-status-info",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 3)

	fetched := &instancev1alpha1.Component{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, fetched)
	require.NoError(t, err)
	assert.Nil(t, fetched.Spec.Component.Version, "spec.component.version should remain nil")
	assert.Equal(t, resources.MetacollectorDefaults.ImageTag, fetched.Status.Version)
	assert.Equal(t, resources.MetacollectorDefaults.ResourceType, fetched.Status.ResourceType)
}

// TestReconcile_FalcosidekickRoleCreation verifies that components with RoleRules
// get a namespace-scoped Role and RoleBinding, and components without ClusterRoleRules
// do NOT get an empty ClusterRole.
func TestReconcile_FalcosidekickRoleCreation(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-sidekick-rbac",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeFalcosidekick},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 5)

	// Verify Role exists with endpoint get permission.
	role := &rbacv1.Role{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, role)
	require.NoError(t, err, "Role should exist for falcosidekick")
	require.NotEmpty(t, role.Rules, "Role should have rules")
	assert.Contains(t, role.Rules[0].Resources, "endpoints", "Role should grant access to endpoints")
	assert.Contains(t, role.Rules[0].Verbs, "get", "Role should grant get verb")

	// Verify RoleBinding exists.
	rb := &rbacv1.RoleBinding{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, rb)
	require.NoError(t, err, "RoleBinding should exist for falcosidekick")
	require.Len(t, rb.Subjects, 1)
	assert.Equal(t, comp.Name, rb.Subjects[0].Name)

	// Verify ClusterRole does NOT exist (falcosidekick has no ClusterRoleRules).
	uniqueName := resources.GenerateUniqueName(comp.Name, testutil.TestNamespace)
	cr := &rbacv1.ClusterRole{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: uniqueName}, cr)
	assert.True(t, errors.IsNotFound(err), "ClusterRole should NOT exist for falcosidekick (no ClusterRoleRules)")

	// Verify Service exists with port 2801.
	svc := &corev1.Service{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, svc)
	require.NoError(t, err)
	require.Len(t, svc.Spec.Ports, 1)
	assert.Equal(t, int32(2801), svc.Spec.Ports[0].Port)

	// Verify Deployment.
	dep := &appsv1.Deployment{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, dep)
	require.NoError(t, err)
	assert.Contains(t, dep.Spec.Template.Spec.Containers[0].Image, image.Falcosidekick)
}

// TestReconcile_RecoveryAfterSubResourceDeletion verifies that the controller
// recreates a sub-resource (ServiceAccount) that was deleted externally.
func TestReconcile_RecoveryAfterSubResourceDeletion(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-recovery",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 5)

	// Verify the ServiceAccount exists.
	sa := &corev1.ServiceAccount{}
	err := k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, sa)
	require.NoError(t, err, "ServiceAccount should exist after initial reconciliation")

	// Delete the ServiceAccount externally to simulate partial failure.
	err = k8sClient.Delete(ctx, sa)
	require.NoError(t, err, "should be able to delete ServiceAccount")

	// Confirm it is actually gone.
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, sa)
	require.True(t, errors.IsNotFound(err), "ServiceAccount should be deleted")

	// Reconcile again -- the controller should recreate the missing resource.
	reconcileN(t, ctx, reconciler, comp.Name, 1)

	// Verify the ServiceAccount was recreated.
	recreated := &corev1.ServiceAccount{}
	err = k8sClient.Get(ctx, types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}, recreated)
	require.NoError(t, err, "ServiceAccount should be recreated after reconciliation")
	assert.Equal(t, comp.Name, recreated.Name)
	require.Len(t, recreated.OwnerReferences, 1)
	assert.Equal(t, "Component", recreated.OwnerReferences[0].Kind)
}

// TestReconcile_TypeChangeDeletesStaleRBAC verifies that changing spec.component.type deletes the RBAC
// resources generated for the previous type that the new one does not require.
func TestReconcile_TypeChangeDeletesStaleRBAC(t *testing.T) {
	ctx := context.Background()
	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-type-change",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	})

	key := types.NamespacedName{Name: comp.Name, Namespace: testutil.TestNamespace}
	clusterKey := types.NamespacedName{Name: resources.GenerateUniqueName(comp.Name, testutil.TestNamespace)}
	// Cluster-scoped objects have no owner and envtest has no garbage collector, so remove them explicitly.
	t.Cleanup(func() {
		meta := metav1.ObjectMeta{Name: clusterKey.Name}
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: meta})
		_ = k8sClient.Delete(ctx, &rbacv1.ClusterRole{ObjectMeta: meta})
	})
	exists := func(key types.NamespacedName, obj client.Object) bool {
		t.Helper()
		err := k8sClient.Get(ctx, key, obj)
		if err != nil {
			require.True(t, errors.IsNotFound(err), "unexpected error: %v", err)
		}
		return err == nil
	}
	setType := func(componentType instancev1alpha1.ComponentType) {
		t.Helper()
		current := &instancev1alpha1.Component{}
		require.NoError(t, k8sClient.Get(ctx, key, current))
		current.Spec.Component.Type = componentType
		require.NoError(t, k8sClient.Update(ctx, current))
	}

	reconciler := newTestReconciler()
	reconcileN(t, ctx, reconciler, comp.Name, 3)
	require.True(t, exists(clusterKey, &rbacv1.ClusterRole{}), "ClusterRole should exist for metacollector")
	require.True(t, exists(clusterKey, &rbacv1.ClusterRoleBinding{}), "ClusterRoleBinding should exist for metacollector")

	setType(instancev1alpha1.ComponentTypeFalcosidekick)
	reconcileN(t, ctx, reconciler, comp.Name, 3)
	assert.False(t, exists(clusterKey, &rbacv1.ClusterRole{}), "ClusterRole of metacollector should be deleted")
	assert.False(t, exists(clusterKey, &rbacv1.ClusterRoleBinding{}), "ClusterRoleBinding of metacollector should be deleted")
	assert.True(t, exists(key, &rbacv1.Role{}), "Role should exist for falcosidekick")
	assert.True(t, exists(key, &rbacv1.RoleBinding{}), "RoleBinding should exist for falcosidekick")

	setType(instancev1alpha1.ComponentTypeMetacollector)
	reconcileN(t, ctx, reconciler, comp.Name, 3)
	assert.False(t, exists(key, &rbacv1.Role{}), "Role of falcosidekick should be deleted")
	assert.False(t, exists(key, &rbacv1.RoleBinding{}), "RoleBinding of falcosidekick should be deleted")
	assert.True(t, exists(clusterKey, &rbacv1.ClusterRole{}), "ClusterRole should exist again for metacollector")
	assert.True(t, exists(clusterKey, &rbacv1.ClusterRoleBinding{}), "ClusterRoleBinding should exist again for metacollector")

	setType(instancev1alpha1.ComponentTypeFalcosidekickUI)
	reconcileN(t, ctx, reconciler, comp.Name, 3)
	assert.False(t, exists(clusterKey, &rbacv1.ClusterRole{}), "ClusterRole of metacollector should be deleted for falcosidekick-ui")
	assert.False(t, exists(clusterKey, &rbacv1.ClusterRoleBinding{}), "ClusterRoleBinding of metacollector should be deleted for falcosidekick-ui")
}

// TestReconcile_KeepsForeignClusterRBAC verifies that cluster-scoped RBAC with the name the Component
// would generate is not deleted when another field manager created it, such as the Falco controller
// for a Falco instance with the same name and namespace.
func TestReconcile_KeepsForeignClusterRBAC(t *testing.T) {
	ctx := context.Background()
	name := "test-foreign-rbac"
	clusterKey := types.NamespacedName{Name: resources.GenerateUniqueName(name, testutil.TestNamespace)}

	foreign := []client.Object{
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: clusterKey.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterKey.Name},
		},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: clusterKey.Name}},
	}
	for _, obj := range foreign {
		require.NoError(t, k8sClient.Create(ctx, obj, client.FieldOwner("falco-controller")))
		t.Cleanup(func() { _ = k8sClient.Delete(ctx, obj) })
	}

	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeFalcosidekick},
		},
	})

	reconcileN(t, ctx, newTestReconciler(), comp.Name, 3)

	require.NoError(t, k8sClient.Get(ctx, clusterKey, &rbacv1.ClusterRole{}), "foreign ClusterRole should be kept")
	require.NoError(t, k8sClient.Get(ctx, clusterKey, &rbacv1.ClusterRoleBinding{}), "foreign ClusterRoleBinding should be kept")
}

// TestSetupWithManager_RecoversOwnedRBAC verifies that the controller watches the Role and
// RoleBinding it owns, so that their deletion or drift is repaired without a Component edit.
func TestSetupWithManager_RecoversOwnedRBAC(t *testing.T) {
	ctx := context.Background()

	mgr := testutil.NewRecoveryManager(t, testEnv.Config, k8sClient.Scheme(), &instancev1alpha1.Component{},
		nil, &cache.Options{ReaderFailOnMissingInformer: true})
	reconciler := NewReconciler(mgr.Client, mgr.GetScheme(), mgr.GetEventRecorder("component-rbac-watch-test"))
	require.NoError(t, reconciler.SetupWithManager(mgr.Manager))
	mgr.Run(t)

	comp := createComponent(t, ctx, &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-rbac-watch",
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeFalcosidekick},
		},
	})
	key := client.ObjectKeyFromObject(comp)

	role := &rbacv1.Role{}
	roleBinding := &rbacv1.RoleBinding{}
	require.Eventually(t, func() bool {
		return k8sClient.Get(ctx, key, role) == nil && k8sClient.Get(ctx, key, roleBinding) == nil
	}, 10*time.Second, 20*time.Millisecond, "Role and RoleBinding must be created")

	// Each step starts from the state restored by the previous one, so it first checks that its object exists.
	t.Run("Role deletion", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, role), "Role must exist before the step")
		originalUID := role.UID
		require.NoError(t, k8sClient.Delete(ctx, role))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, role) == nil && role.UID != originalUID
		}, 10*time.Second, 20*time.Millisecond, "Role deletion must recover without a Component edit")
	})

	t.Run("Role drift", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, role), "Role must exist before the step")
		role.Rules[0].Verbs = []string{"get", "list"}
		require.NoError(t, k8sClient.Update(ctx, role))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, role) == nil && len(role.Rules) == 1 &&
				slices.Equal(role.Rules[0].Verbs, []string{"get"})
		}, 10*time.Second, 20*time.Millisecond, "Role drift must recover without a Component edit")
	})

	t.Run("Role owner reference removal", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, role), "Role must exist before the step")
		role.SetOwnerReferences(nil)
		require.NoError(t, k8sClient.Update(ctx, role))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, role) == nil && metav1.IsControlledBy(role, comp)
		}, 10*time.Second, 20*time.Millisecond, "Role owner reference removal must recover without a Component edit")
	})

	t.Run("RoleBinding deletion", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, roleBinding), "RoleBinding must exist before the step")
		originalUID := roleBinding.UID
		require.NoError(t, k8sClient.Delete(ctx, roleBinding))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, roleBinding) == nil && roleBinding.UID != originalUID
		}, 10*time.Second, 20*time.Millisecond, "RoleBinding deletion must recover without a Component edit")
	})

	t.Run("RoleBinding drift", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, roleBinding), "RoleBinding must exist before the step")
		wantSubjects := slices.Clone(roleBinding.Subjects)
		require.NotEmpty(t, wantSubjects)
		roleBinding.Subjects[0].Name = "drifted"
		require.NoError(t, k8sClient.Update(ctx, roleBinding))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, roleBinding) == nil && slices.Equal(roleBinding.Subjects, wantSubjects)
		}, 10*time.Second, 20*time.Millisecond, "RoleBinding drift must recover without a Component edit")
	})

	t.Run("RoleBinding owner reference removal", func(t *testing.T) {
		mgr.WaitForQuiet(t)
		require.NoError(t, k8sClient.Get(ctx, key, roleBinding), "RoleBinding must exist before the step")
		roleBinding.SetOwnerReferences(nil)
		require.NoError(t, k8sClient.Update(ctx, roleBinding))
		require.Eventually(t, func() bool {
			return k8sClient.Get(ctx, key, roleBinding) == nil && metav1.IsControlledBy(roleBinding, comp)
		}, 10*time.Second, 20*time.Millisecond, "RoleBinding owner reference removal must recover without a Component edit")
	})
}
