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
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/builders"
	"github.com/falcosecurity/falco-operator/internal/pkg/common"
	"github.com/falcosecurity/falco-operator/internal/pkg/image"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

const defaultName = "test"

// testContainerName is the container name from the registered Falco defaults.
var testContainerName = resources.FalcoDefaults.ContainerName

// newTestFalco returns a bare Falco fixture named defaultName in testutil.TestNamespace.
func newTestFalco() *instancev1alpha1.Falco {
	return &instancev1alpha1.Falco{
		ObjectMeta: metav1.ObjectMeta{
			Name:      defaultName,
			Namespace: testutil.TestNamespace,
			UID:       "test-falco",
		},
	}
}

// controlledBy sets falco as the controller of obj, as the reconciler does on the workloads it creates.
func controlledBy[T client.Object](t *testing.T, falco *instancev1alpha1.Falco, obj T) T {
	t.Helper()
	require.NoError(t, ctrl.SetControllerReference(falco, obj, testutil.Scheme(t, instancev1alpha1.AddToScheme)))
	return obj
}

// newTestFalcoType returns a Falco fixture with the given Spec.Type set.
func newTestFalcoType(t string) *instancev1alpha1.Falco {
	f := newTestFalco()
	f.Spec.Type = &t
	return f
}

func TestEnsureFinalizer(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name        string
		falco       *instancev1alpha1.Falco
		patchErr    error
		wantUpdated bool
		wantErr     string
	}{
		{
			name:        "adds finalizer when not present",
			falco:       newTestFalco(),
			wantUpdated: true,
		},
		{
			name: "no-op when finalizer already present",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalco()
				f.Finalizers = []string{finalizer}
				return f
			}(),
			wantUpdated: false,
		},
		{
			name:     "returns error when patch fails",
			falco:    newTestFalco(),
			patchErr: fmt.Errorf("injected patch error"),
			wantErr:  "injected patch error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.falco)
			if tt.patchErr != nil {
				builder = builder.WithInterceptorFuncs(interceptor.Funcs{
					Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
						return tt.patchErr
					},
				})
			}
			cl := builder.Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			updated, err := r.ensureFinalizer(context.Background(), tt.falco)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.False(t, updated)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantUpdated, updated)

			fetched := &instancev1alpha1.Falco{}
			err = cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), fetched)
			require.NoError(t, err)
			assert.Contains(t, fetched.Finalizers, finalizer)
		})
	}
}

func TestHandleDeletion(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	now := metav1.Now()

	withFinalizer := func() *instancev1alpha1.Falco {
		f := newTestFalco()
		f.Finalizers = []string{finalizer}
		return f
	}
	withFinalizerAndDeletion := func() *instancev1alpha1.Falco {
		f := withFinalizer()
		f.DeletionTimestamp = &now
		return f
	}
	withDeletionOnly := func() *instancev1alpha1.Falco {
		f := newTestFalco()
		f.DeletionTimestamp = &now
		return f
	}

	tests := []struct {
		name                   string
		falco                  *instancev1alpha1.Falco
		createClusterResources bool
		skipFalcoInClient      bool
		crbDeleteErr           error
		crDeleteErr            error
		patchErr               error
		wantErr                string
		wantHandled            bool
		wantFinalizerPresent   bool
		wantClusterResExist    bool
	}{
		{
			name:                   "preserves finalizer and resources when not marked for deletion",
			falco:                  withFinalizer(),
			createClusterResources: true,
			wantHandled:            false,
			wantFinalizerPresent:   true,
			wantClusterResExist:    true,
		},
		{
			name:                   "handles deletion when cluster resources do not exist",
			falco:                  withFinalizerAndDeletion(),
			createClusterResources: false,
			wantHandled:            true,
			wantFinalizerPresent:   false,
			wantClusterResExist:    false,
		},
		{
			name:                   "removes cluster resources and finalizer during deletion",
			falco:                  withFinalizerAndDeletion(),
			createClusterResources: true,
			wantHandled:            true,
			wantFinalizerPresent:   false,
			wantClusterResExist:    false,
		},
		{
			name:                 "returns early when deleted without finalizer",
			falco:                withDeletionOnly(),
			skipFalcoInClient:    true,
			wantHandled:          true,
			wantFinalizerPresent: false,
			wantClusterResExist:  false,
		},
		{
			name:         "returns error when ClusterRoleBinding deletion fails",
			falco:        withFinalizerAndDeletion(),
			crbDeleteErr: fmt.Errorf("injected delete error"),
			wantErr:      "injected delete error",
		},
		{
			name:        "returns error when ClusterRole deletion fails",
			falco:       withFinalizerAndDeletion(),
			crDeleteErr: fmt.Errorf("injected delete error"),
			wantErr:     "injected delete error",
		},
		{
			name:     "returns error when finalizer removal patch fails",
			falco:    withFinalizerAndDeletion(),
			patchErr: fmt.Errorf("injected patch error"),
			wantErr:  "injected patch error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs []client.Object
			if !tt.skipFalcoInClient {
				objs = append(objs, tt.falco)
			}
			if tt.createClusterResources {
				objs = append(objs,
					builders.NewClusterRole().WithName(resources.GenerateUniqueName(defaultName, testutil.TestNamespace)).Build(),
					builders.NewClusterRoleBinding().WithName(resources.GenerateUniqueName(defaultName, testutil.TestNamespace)).Build(),
				)
			}

			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
			if tt.crbDeleteErr != nil || tt.crDeleteErr != nil || tt.patchErr != nil {
				funcs := interceptor.Funcs{}
				if tt.crbDeleteErr != nil || tt.crDeleteErr != nil {
					funcs.Delete = func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if u, ok := obj.(*unstructured.Unstructured); ok {
							if u.GetKind() == "ClusterRoleBinding" && tt.crbDeleteErr != nil {
								return tt.crbDeleteErr
							}
							if u.GetKind() == "ClusterRole" && tt.crDeleteErr != nil {
								return tt.crDeleteErr
							}
						}
						return cl.Delete(ctx, obj, opts...)
					}
				}
				if tt.patchErr != nil {
					funcs.Patch = func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
						return tt.patchErr
					}
				}
				builder = builder.WithInterceptorFuncs(funcs)
			}
			cl := builder.Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			handled, err := r.handleDeletion(context.Background(), tt.falco)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.False(t, handled)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantHandled, handled)

			if tt.wantFinalizerPresent {
				assert.Contains(t, tt.falco.Finalizers, finalizer)
			} else {
				assert.NotContains(t, tt.falco.Finalizers, finalizer)
			}

			uniqueName := resources.GenerateUniqueName(defaultName, testutil.TestNamespace)
			crErr := cl.Get(context.Background(), client.ObjectKey{Name: uniqueName}, &rbacv1.ClusterRole{})
			crbErr := cl.Get(context.Background(), client.ObjectKey{Name: uniqueName}, &rbacv1.ClusterRoleBinding{})

			if tt.wantClusterResExist {
				assert.NoError(t, crErr, "ClusterRole should exist")
				assert.NoError(t, crbErr, "ClusterRoleBinding should exist")
			} else if tt.createClusterResources {
				assert.Error(t, crErr, "ClusterRole should be deleted")
				assert.Error(t, crbErr, "ClusterRoleBinding should be deleted")
			}
		})
	}
}

func TestComputeAvailableCondition(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name                string
		falco               *instancev1alpha1.Falco
		workload            client.Object
		wantDesired         int32
		wantAvailable       int32
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
		wantEventMessage    string
	}{
		{
			name: "deployment available: applies status and emits event",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoType(resources.ResourceTypeDeployment)
				f.Spec.Replicas = new(int32(2))
				return f
			}(),
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: testutil.TestNamespace},
				Status:     appsv1.DeploymentStatus{ReadyReplicas: 2, AvailableReplicas: 2},
			},
			wantDesired: 2, wantAvailable: 2,
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonDeploymentAvailable,
			wantEventMessage:    instance.MessageDeploymentAvailable,
		},
		{
			name:  "daemonset available: applies status and emits event",
			falco: newTestFalcoType(resources.ResourceTypeDaemonSet),
			workload: &appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: testutil.TestNamespace},
				Status:     appsv1.DaemonSetStatus{DesiredNumberScheduled: 3, NumberAvailable: 3},
			},
			wantDesired: 3, wantAvailable: 3,
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonDaemonSetAvailable,
			wantEventMessage:    instance.MessageDaemonSetAvailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := []client.Object{tt.falco}
			if tt.workload != nil {
				objs = append(objs, tt.workload)
			}
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(tt.falco).Build()
			recorder := events.NewFakeRecorder(10)
			r := NewReconciler(cl, scheme, recorder)

			err := r.computeAvailableCondition(context.Background(), tt.falco)
			require.NoError(t, err)

			assert.Equal(t, tt.wantDesired, tt.falco.Status.DesiredReplicas)
			assert.Equal(t, tt.wantAvailable, tt.falco.Status.AvailableReplicas)

			testutil.RequireCondition(t, tt.falco.Status.Conditions,
				commonv1alpha1.ConditionAvailable.String(),
				tt.wantConditionStatus, tt.wantConditionReason)

			select {
			case event := <-recorder.Events:
				assert.Contains(t, event, tt.wantEventMessage)
			default:
				t.Fatal("expected event to be emitted")
			}
		})
	}
}

func TestCleanupDualDeployments(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name         string
		falco        *instancev1alpha1.Falco
		existingObjs []client.Object
		getErr       error
		deleteErr    error
		wantDeleted  string        // "Deployment" or "DaemonSet" that should be deleted
		wantKept     client.Object // workload of the other type that should not be deleted
		wantErr      string
	}{
		{
			name:  "preserves Deployment when no DaemonSet exists",
			falco: newTestFalcoType(resources.ResourceTypeDeployment),
			existingObjs: []client.Object{
				builders.NewDeployment().WithName("test").WithNamespace(testutil.TestNamespace).Build(),
			},
		},
		{
			name:  "deletes DaemonSet when type is Deployment",
			falco: newTestFalcoType(resources.ResourceTypeDeployment),
			existingObjs: []client.Object{
				controlledBy(t, newTestFalco(), builders.NewDaemonSet().WithName("test").WithNamespace(testutil.TestNamespace).Build()),
			},
			wantDeleted: resources.ResourceTypeDaemonSet,
		},
		{
			name:  "deletes Deployment when type is DaemonSet",
			falco: newTestFalcoType(resources.ResourceTypeDaemonSet),
			existingObjs: []client.Object{
				controlledBy(t, newTestFalco(), builders.NewDeployment().WithName("test").WithNamespace(testutil.TestNamespace).Build()),
			},
			wantDeleted: resources.ResourceTypeDeployment,
		},
		{
			name:  "keeps a DaemonSet without a controller",
			falco: newTestFalcoType(resources.ResourceTypeDeployment),
			existingObjs: []client.Object{
				builders.NewDaemonSet().WithName("test").WithNamespace(testutil.TestNamespace).Build(),
			},
			wantKept: &appsv1.DaemonSet{},
		},
		{
			name:  "keeps a Deployment without a controller",
			falco: newTestFalcoType(resources.ResourceTypeDaemonSet),
			existingObjs: []client.Object{
				builders.NewDeployment().WithName("test").WithNamespace(testutil.TestNamespace).Build(),
			},
			wantKept: &appsv1.Deployment{},
		},
		{
			name:  "keeps a Deployment controlled by another object",
			falco: newTestFalcoType(resources.ResourceTypeDaemonSet),
			existingObjs: []client.Object{
				controlledBy(t, &instancev1alpha1.Falco{ObjectMeta: metav1.ObjectMeta{
					Name: "other", Namespace: testutil.TestNamespace, UID: "other-falco",
				}}, builders.NewDeployment().WithName("test").WithNamespace(testutil.TestNamespace).Build()),
			},
			wantKept: &appsv1.Deployment{},
		},
		{
			name:    "returns error when Get fails with non-NotFound",
			falco:   newTestFalcoType(resources.ResourceTypeDeployment),
			getErr:  fmt.Errorf("injected get error"),
			wantErr: "injected get error",
		},
		{
			name:  "returns error when Delete fails",
			falco: newTestFalcoType(resources.ResourceTypeDeployment),
			existingObjs: []client.Object{
				controlledBy(t, newTestFalco(), builders.NewDaemonSet().WithName("test").WithNamespace(testutil.TestNamespace).Build()),
			},
			deleteErr: fmt.Errorf("injected delete error"),
			wantErr:   "injected delete error",
		},
		{
			name:  "ignores a workload deleted by someone else",
			falco: newTestFalcoType(resources.ResourceTypeDeployment),
			existingObjs: []client.Object{
				controlledBy(t, newTestFalco(), builders.NewDaemonSet().WithName("test").WithNamespace(testutil.TestNamespace).Build()),
			},
			deleteErr: k8serrors.NewNotFound(appsv1.Resource("daemonsets"), "test"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := append([]client.Object{tt.falco}, tt.existingObjs...)
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
			if tt.getErr != nil || tt.deleteErr != nil {
				funcs := interceptor.Funcs{}
				if tt.getErr != nil {
					funcs.Get = func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if _, ok := obj.(*unstructured.Unstructured); ok {
							return tt.getErr
						}
						return cl.Get(ctx, key, obj, opts...)
					}
				}
				if tt.deleteErr != nil {
					funcs.Delete = func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						deleteOpts := (&client.DeleteOptions{}).ApplyOptions(opts)
						require.NotNil(t, deleteOpts.Preconditions, "only the workload that was checked should be deleted")
						assert.Equal(t, new(obj.GetUID()), deleteOpts.Preconditions.UID)
						return tt.deleteErr
					}
				}
				builder = builder.WithInterceptorFuncs(funcs)
			}
			cl := builder.Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			err := r.cleanupDualDeployments(context.Background(), tt.falco)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}

			require.NoError(t, err)

			if tt.wantKept != nil {
				require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), tt.wantKept))
				return
			}
			if tt.deleteErr != nil {
				return
			}

			switch tt.wantDeleted {
			case resources.ResourceTypeDaemonSet:
				ds := &appsv1.DaemonSet{}
				err := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), ds)
				assert.Error(t, err, "DaemonSet should be deleted")
			case resources.ResourceTypeDeployment:
				dep := &appsv1.Deployment{}
				err := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), dep)
				assert.Error(t, err, "Deployment should be deleted")
			default:
				if *tt.falco.Spec.Type == resources.ResourceTypeDeployment {
					dep := &appsv1.Deployment{}
					err := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), dep)
					assert.NoError(t, err, "Deployment should still exist")
				}
				if *tt.falco.Spec.Type == resources.ResourceTypeDaemonSet {
					ds := &appsv1.DaemonSet{}
					err := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), ds)
					assert.NoError(t, err, "DaemonSet should still exist")
				}
			}
		})
	}
}

func TestEnsureResourceErrors(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name     string
		getErr   error
		applyErr error
		wantErr  string
	}{
		{
			name:    "returns error when fetching existing resource fails",
			getErr:  fmt.Errorf("injected get error"),
			wantErr: "unable to fetch existing",
		},
		{
			name:     "returns error when apply fails",
			applyErr: fmt.Errorf("injected apply error"),
			wantErr:  "unable to apply",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			falco := newTestFalco()
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco)
			funcs := interceptor.Funcs{}
			if tt.getErr != nil {
				funcs.Get = func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*unstructured.Unstructured); ok {
						return tt.getErr
					}
					return cl.Get(ctx, key, obj, opts...)
				}
			}
			if tt.applyErr != nil {
				funcs.Apply = func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
					return tt.applyErr
				}
			}
			cl := builder.WithInterceptorFuncs(funcs).Build()

			err := instance.EnsureResource(context.Background(), cl, events.NewFakeRecorder(10), falco, fieldManager,
				resources.GenerateServiceAccount(falco),
				instance.GenerateOptions{SetControllerRef: true, IsClusterScoped: false},
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestPatchStatus(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType(resources.ResourceTypeDeployment)
	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(falco).
		WithStatusSubresource(falco).
		Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	fetched := &instancev1alpha1.Falco{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(falco), fetched))

	fetched.Status.Conditions = []metav1.Condition{
		common.NewReconciledCondition(metav1.ConditionTrue,
			instance.ReasonResourceCreated, instance.MessageResourceCreated, fetched.Generation),
	}
	fetched.Status.DesiredReplicas = 1
	fetched.Status.AvailableReplicas = 1

	require.NoError(t, r.patchStatus(context.Background(), fetched))

	obj := &instancev1alpha1.Falco{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(falco), obj))
	testutil.RequireCondition(t, obj.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionTrue, instance.ReasonResourceCreated)
	assert.Equal(t, int32(1), obj.Status.DesiredReplicas)
	assert.Equal(t, int32(1), obj.Status.AvailableReplicas)
}

func TestEnsureDeployment(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name                string
		falco               *instancev1alpha1.Falco
		existingObjs        []client.Object
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
		wantKind            string
	}{
		{
			name:                "creates Deployment with default values and default Falco version",
			falco:               newTestFalcoType(resources.ResourceTypeDeployment),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantKind:            resources.ResourceTypeDeployment,
		},
		{
			name: "creates Deployment with custom version",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoType(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.38.0")
				return f
			}(),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantKind:            resources.ResourceTypeDeployment,
		},
		{
			name:                "creates DaemonSet",
			falco:               newTestFalcoType(resources.ResourceTypeDaemonSet),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantKind:            resources.ResourceTypeDaemonSet,
		},
		{
			name: "updates existing Deployment",
			falco: func() *instancev1alpha1.Falco {
				f := newTestFalcoType(resources.ResourceTypeDeployment)
				f.Spec.Version = new("0.39.0")
				return f
			}(),
			existingObjs: []client.Object{
				builders.NewDeployment().WithName("test").WithNamespace(testutil.TestNamespace).
					WithSelector(map[string]string{
						"app.kubernetes.io/name": "test", "app.kubernetes.io/instance": "test",
					}).
					AddContainer(&corev1.Container{
						Name:  testContainerName,
						Image: buildFalcoImageStringFromVersion("0.38.0"),
					}).Build(),
			},
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceUpdated,
			wantKind:            resources.ResourceTypeDeployment,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := append([]client.Object{tt.falco}, tt.existingObjs...)
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			err := r.ensureDeployment(context.Background(), tt.falco)
			require.NoError(t, err)

			testutil.RequireCondition(t, tt.falco.Status.Conditions,
				commonv1alpha1.ConditionReconciled.String(),
				tt.wantConditionStatus, tt.wantConditionReason)

			switch tt.wantKind {
			case resources.ResourceTypeDaemonSet:
				ds := &appsv1.DaemonSet{}
				require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), ds))
				require.NotEmpty(t, ds.Spec.Template.Spec.Containers)
				assert.Contains(t, ds.Spec.Template.Spec.Containers[0].Image, "falco")
				require.Len(t, ds.GetOwnerReferences(), 1)
				assert.Equal(t, tt.falco.Name, ds.GetOwnerReferences()[0].Name)
			case resources.ResourceTypeDeployment:
				dep := &appsv1.Deployment{}
				require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(tt.falco), dep))
				require.NotEmpty(t, dep.Spec.Template.Spec.Containers)
				actualImage := dep.Spec.Template.Spec.Containers[0].Image
				if tt.falco.Spec.Version != nil {
					wantImage := buildFalcoImageStringFromVersion(*tt.falco.Spec.Version)
					assert.Equal(t, wantImage, actualImage)
				} else {
					// When no version is specified, the controller must use the default from FalcoDefaults.
					wantImage := fmt.Sprintf("%s/%s/%s:%s", image.Registry, image.Namespace, image.Falco, resources.FalcoDefaults.ImageTag)
					assert.Equal(t, wantImage, actualImage,
						"default Falco image must use FalcoDefaults.ImageTag when spec.version is nil")
				}
				require.Len(t, dep.GetOwnerReferences(), 1)
				assert.Equal(t, tt.falco.Name, dep.GetOwnerReferences()[0].Name)
			default:
				assert.Fail(t, "unknown resource type")
			}
		})
	}
}

// TestReconcileLabelExclusion verifies the contract of the label filter: keys
// propagated from the Falco resource's metadata are dropped from generated
// resources (cluster-scoped, workload metadata and pod template), pod selector
// labels are always preserved, and the Falco resource itself is never mutated.
func TestReconcileLabelExclusion(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name        string
		crLabels    map[string]string
		excluded    []string
		wantAbsent  []string          // keys that must NOT appear on generated resources
		wantPodTmpl map[string]string // keys+values that must appear in the pod template
		wantCRKeeps []string          // keys the Falco resource must retain
	}{
		{
			name:        "tracking label is not propagated, benign label is",
			crLabels:    map[string]string{"argocd.argoproj.io/instance": "tracked", "team": "secops"},
			excluded:    []string{"argocd.argoproj.io/instance"},
			wantAbsent:  []string{"argocd.argoproj.io/instance"},
			wantPodTmpl: map[string]string{"team": "secops", "app.kubernetes.io/name": "test", "app.kubernetes.io/instance": "test"},
			wantCRKeeps: []string{"argocd.argoproj.io/instance"},
		},
		{
			name:        "excluding a selector key still preserves it in the pod template",
			crLabels:    map[string]string{"app.kubernetes.io/instance": "custom", "app.kubernetes.io/version": "1.0", "team": "secops"},
			excluded:    []string{"app.kubernetes.io/*"},
			wantAbsent:  []string{"app.kubernetes.io/version"},
			wantPodTmpl: map[string]string{"team": "secops", "app.kubernetes.io/name": "test", "app.kubernetes.io/instance": "test"},
		},
		{
			name:        "disabled filter propagates labels unchanged",
			crLabels:    map[string]string{"argocd.argoproj.io/instance": "tracked"},
			excluded:    nil,
			wantPodTmpl: map[string]string{"argocd.argoproj.io/instance": "tracked", "app.kubernetes.io/name": "test", "app.kubernetes.io/instance": "test"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			falco := newTestFalcoType(resources.ResourceTypeDaemonSet)
			falco.Labels = tt.crLabels
			// Sets the finalizer directly before Reconcile runs.
			falco.Finalizers = []string{finalizer}
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).
				WithStatusSubresource(falco).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10),
				WithLabelFilter(instance.NewLabelFilter(tt.excluded)))

			_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(falco)})
			require.NoError(t, err)

			ds := &appsv1.DaemonSet{}
			require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(falco), ds))
			cr := &rbacv1.ClusterRole{}
			require.NoError(t, cl.Get(context.Background(),
				client.ObjectKey{Name: resources.GenerateUniqueName(falco.Name, falco.Namespace)}, cr))

			for _, k := range tt.wantAbsent {
				assert.NotContains(t, cr.Labels, k, "ClusterRole must not carry %s", k)
				assert.NotContains(t, ds.Labels, k, "DaemonSet metadata must not carry %s", k)
				assert.NotContains(t, ds.Spec.Template.Labels, k, "pod template must not carry %s", k)
			}
			for k, v := range tt.wantPodTmpl {
				assert.Equal(t, v, ds.Spec.Template.Labels[k], "pod template label %s", k)
			}

			// The pod template must always remain a superset of the immutable selector.
			require.NotEmpty(t, ds.Spec.Selector.MatchLabels)
			for k, v := range ds.Spec.Selector.MatchLabels {
				assert.Equal(t, v, ds.Spec.Template.Labels[k], "pod template must satisfy selector key %s", k)
			}

			// The Falco resource itself must keep its original labels.
			srv := &instancev1alpha1.Falco{}
			require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(falco), srv))
			for _, k := range tt.wantCRKeeps {
				assert.Contains(t, srv.Labels, k, "Falco resource must retain %s", k)
			}
		})
	}
}

// TestEnsureDeploymentWithCustomPodTemplateSpec verifies that ensureDeployment includes the
// user-specified container image from a custom PodTemplateSpec.
func TestEnsureDeploymentWithCustomPodTemplateSpec(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType(resources.ResourceTypeDeployment)
	falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: testContainerName, Image: "custom-image:latest"}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	require.NoError(t, r.ensureDeployment(context.Background(), falco))

	dep := &appsv1.Deployment{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(falco), dep))

	foundCustomContainer := false
	for _, c := range dep.Spec.Template.Spec.Containers {
		if c.Image == "custom-image:latest" {
			foundCustomContainer = true
			break
		}
	}
	assert.True(t, foundCustomContainer, "Deployment should contain user-specified container image")
}

func TestEnsureConfigMapError(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType("InvalidType")
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	err := r.ensureConfigMap(context.Background(), falco, "InvalidType", defaultsFor(falco, "InvalidType").effective)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported falco type")
}

// Only a Falco with the reload_control listener gets it enabled: an earlier one reports the key as
// a schema violation.
func TestEnsureConfigMapReloadControl(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	for version, wantEnabled := range map[string]bool{falcoWithoutSocket: false, falcoWithSocket: true} {
		for _, kind := range []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet} {
			t.Run(version+"/"+kind, func(t *testing.T) {
				falco := newTestFalcoType(kind)
				falco.Spec.Version = new(version)
				cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).Build()
				r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

				require.NoError(t, r.ensureConfigMap(t.Context(), falco, kind, defaultsFor(falco, kind).effective))

				configMap := &corev1.ConfigMap{}
				require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), configMap))
				if wantEnabled {
					assert.Contains(t, configMap.Data["falco.yaml"], "reload_control:")
				} else {
					assert.Equal(t, resources.FalcoDefaults.ConfigMapData[kind], configMap.Data)
				}
			})
		}
	}
}

func TestReconcileWorkloadSwitchPreservesPreviousOnInvalidOverlay(t *testing.T) {
	overlays := []struct {
		name, wantErr string
		podSpec       corev1.PodSpec
	}{
		{name: "sidecar among the init containers", wantErr: "must be configured in spec.podTemplateSpec.spec.containers",
			podSpec: corev1.PodSpec{InitContainers: []corev1.Container{{Name: resources.FalcoDefaults.SidecarContainerName}}}},
		{name: "hostPID with shareProcessNamespace", wantErr: hostPIDSharingError,
			podSpec: corev1.PodSpec{HostPID: true, ShareProcessNamespace: new(true)}},
	}
	for i := range 2 * len(overlays) {
		overlay := overlays[i/2]
		desiredKind := []string{resources.ResourceTypeDeployment, resources.ResourceTypeDaemonSet}[i%2]
		t.Run(desiredKind+"/"+overlay.name, func(t *testing.T) {
			scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
			falco := newTestFalcoType(desiredKind)
			falco.Finalizers = []string{finalizer}
			falco.Status.Version = "previous-version"
			falco.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{Spec: overlay.podSpec}
			previousKind := resources.ResourceTypeDaemonSet
			var previous client.Object = builders.NewDaemonSet().WithName(falco.Name).WithNamespace(falco.Namespace).Build()
			if desiredKind == resources.ResourceTypeDaemonSet {
				previousKind = resources.ResourceTypeDeployment
				previous = builders.NewDeployment().WithName(falco.Name).WithNamespace(falco.Namespace).Build()
			}
			previous.SetUID("previous-workload")
			controlledBy(t, falco, previous)
			configMap := builders.NewConfigMap().WithName(falco.Name).WithNamespace(falco.Namespace).
				WithData(resources.FalcoDefaults.ConfigMapData[previousKind]).Build()
			previousConfigMap := configMap.DeepCopy()
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco, previous, configMap).
				WithStatusSubresource(falco).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(20))
			req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(falco)}

			_, err := r.Reconcile(t.Context(), req)
			require.ErrorContains(t, err, overlay.wantErr)
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, previous), "invalid replacement must not delete the running workload")
			assert.Equal(t, "previous-workload", string(previous.GetUID()))
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, configMap))
			assert.Equal(t, previousConfigMap.Data, configMap.Data, "replacement Pods must retain the previous workload's configuration")
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, falco))
			testutil.RequireCondition(t, falco.Status.Conditions, commonv1alpha1.ConditionReconciled.String(),
				metav1.ConditionFalse, instance.ReasonApplyConfigurationError)
			assert.Equal(t, "previous-version", falco.Status.Version, "the previous workload is the one still deployed")

			falco.Spec.PodTemplateSpec = nil
			require.NoError(t, cl.Update(t.Context(), falco))
			_, err = r.Reconcile(t.Context(), req)
			require.NoError(t, err)
			assert.True(t, k8serrors.IsNotFound(cl.Get(t.Context(), req.NamespacedName, previous)))
			replacement := &unstructured.Unstructured{}
			replacement.SetAPIVersion(appsv1.SchemeGroupVersion.String())
			replacement.SetKind(desiredKind)
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, replacement))
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, configMap))
			wantDefaults := resources.FalcoDefaultsFor(resources.FalcoDefaults.ImageTag)
			assert.Equal(t, wantDefaults.ConfigMapData[desiredKind], configMap.Data)
			require.NoError(t, cl.Get(t.Context(), req.NamespacedName, falco))
			testutil.RequireCondition(t, falco.Status.Conditions, commonv1alpha1.ConditionReconciled.String(),
				metav1.ConditionTrue, instance.ReasonResourceCreated)
			assert.Equal(t, resources.FalcoDefaults.ImageTag, falco.Status.Version)
		})
	}
}

// The workload, the ConfigMap and the reported version come from the version and the driver of the Falco.
func TestEnsureDeploymentDriver(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	for _, tt := range []struct {
		name, wantKind string
		driver         *instancev1alpha1.FalcoDriver
		wantDevVolume  bool
	}{
		{name: "unset", wantKind: instancev1alpha1.DriverKindNoDriver},
		{name: "kmod", driver: &instancev1alpha1.FalcoDriver{Kind: instancev1alpha1.DriverKindKmod},
			wantKind: instancev1alpha1.DriverKindKmod, wantDevVolume: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			falco := newTestFalcoType(resources.ResourceTypeDeployment)
			falco.Spec.Version = new(falcoWithoutSocket)
			falco.Spec.Driver = tt.driver
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			require.NoError(t, r.ensureDeployment(t.Context(), falco))

			configMap := &corev1.ConfigMap{}
			require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), configMap))
			assert.Contains(t, configMap.Data["falco.yaml"], "engine:\n  kind: "+tt.wantKind+"\n")

			deployment := &appsv1.Deployment{}
			require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), deployment))
			hasDevVolume := slices.ContainsFunc(deployment.Spec.Template.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == "dev-fs" })
			assert.Equal(t, tt.wantDevVolume, hasDevVolume)
			assert.Equal(t, falcoWithoutSocket, falco.Status.Version)
		})
	}
}

func TestEnsureDeploymentConfigMapError(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType(resources.ResourceTypeDeployment)
	previous := controlledBy(t, falco, builders.NewDaemonSet().WithName(falco.Name).WithNamespace(falco.Namespace).Build())
	configMapErr := fmt.Errorf("injected ConfigMap apply error")
	failConfigMap := true
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco, previous).
		WithInterceptorFuncs(interceptor.Funcs{
			Apply: func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				if resource, ok := obj.(runtime.Object); ok && resource.GetObjectKind().GroupVersionKind().Kind == "ConfigMap" && failConfigMap {
					return configMapErr
				}
				return cl.Apply(ctx, obj, opts...)
			},
		}).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	require.ErrorIs(t, r.ensureDeployment(t.Context(), falco), configMapErr)
	testutil.RequireCondition(t, falco.Status.Conditions, commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionFalse, instance.ReasonResourceApplyError)
	require.Len(t, falco.Status.Conditions, 1)
	assert.Contains(t, falco.Status.Conditions[0].Message, "ConfigMap")
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), previous))
	assert.True(t, k8serrors.IsNotFound(cl.Get(t.Context(), client.ObjectKeyFromObject(falco), &appsv1.Deployment{})))

	failConfigMap = false
	require.NoError(t, r.ensureDeployment(t.Context(), falco))
	assert.True(t, k8serrors.IsNotFound(cl.Get(t.Context(), client.ObjectKeyFromObject(falco), previous)))
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), &appsv1.Deployment{}))
	testutil.RequireCondition(t, falco.Status.Conditions, commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionTrue, instance.ReasonResourceCreated)
}

func TestEnsureDeploymentCleanupError(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType(resources.ResourceTypeDeployment)
	previous := controlledBy(t, falco, builders.NewDaemonSet().WithName(falco.Name).WithNamespace(falco.Namespace).Build())
	cleanupErr := fmt.Errorf("injected cleanup error")
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco, previous).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if obj.GetObjectKind().GroupVersionKind().Kind == resources.ResourceTypeDaemonSet {
					return cleanupErr
				}
				return cl.Delete(ctx, obj, opts...)
			},
		}).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	require.ErrorIs(t, r.ensureDeployment(t.Context(), falco), cleanupErr)
	testutil.RequireCondition(t, falco.Status.Conditions, commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionFalse, instance.ReasonDeletionError)
	require.NoError(t, cl.Get(t.Context(), client.ObjectKeyFromObject(falco), previous))
	assert.True(t, k8serrors.IsNotFound(cl.Get(t.Context(), client.ObjectKeyFromObject(falco), &appsv1.Deployment{})))
}

func TestEnsureDeploymentApplyConfigError(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	falco := newTestFalcoType("InvalidType")
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(falco).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	err := r.ensureDeployment(context.Background(), falco)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported resource type")
	testutil.RequireCondition(t, falco.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionFalse, instance.ReasonApplyConfigurationError)
}

func TestEnsureDeploymentOwnerReferenceError(t *testing.T) {
	// An empty scheme has no GVK registered for Falco, so SetControllerReference fails.
	emptyScheme := runtime.NewScheme()
	falco := newTestFalcoType(resources.ResourceTypeDeployment)
	cl := fake.NewClientBuilder().WithScheme(testutil.Scheme(t, instancev1alpha1.AddToScheme)).WithObjects(falco).Build()
	r := NewReconciler(cl, emptyScheme, events.NewFakeRecorder(10))

	err := r.ensureDeployment(context.Background(), falco)
	require.Error(t, err)
	testutil.RequireCondition(t, falco.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionFalse, instance.ReasonOwnerReferenceError)
}

func TestEnsureDeploymentErrors(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name                string
		falco               *instancev1alpha1.Falco
		existingDeployment  bool
		getErr              error
		applyErr            error
		wantErr             string
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
	}{
		{
			name:                "returns error when fetching existing resource fails",
			falco:               newTestFalcoType(resources.ResourceTypeDeployment),
			getErr:              fmt.Errorf("injected get error"),
			wantErr:             "injected get error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonExistingResourceError,
		},
		{
			name:                "returns error when Apply fails on create",
			falco:               newTestFalcoType(resources.ResourceTypeDeployment),
			applyErr:            fmt.Errorf("injected apply error"),
			wantErr:             "injected apply error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonApplyPatchErrorOnCreate,
		},
		{
			name:                "returns error when Apply fails on update",
			falco:               newTestFalcoType(resources.ResourceTypeDeployment),
			existingDeployment:  true,
			applyErr:            fmt.Errorf("injected apply error"),
			wantErr:             "injected apply error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonApplyPatchErrorOnUpdate,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.falco)
			if tt.existingDeployment {
				builder = builder.WithObjects(&appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: testutil.TestNamespace},
					Spec: appsv1.DeploymentSpec{
						Selector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"app.kubernetes.io/name": "test", "app.kubernetes.io/instance": "test"},
						},
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								Containers: []corev1.Container{{Name: testContainerName, Image: "old:version"}},
							},
						},
					},
				})
			}
			funcs := interceptor.Funcs{}
			if tt.getErr != nil {
				funcs.Get = func(ctx context.Context, cl client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if _, ok := obj.(*unstructured.Unstructured); ok && obj.GetObjectKind().GroupVersionKind().Kind == resources.ResourceTypeDeployment {
						return tt.getErr
					}
					return cl.Get(ctx, key, obj, opts...)
				}
			}
			if tt.applyErr != nil {
				funcs.Apply = func(ctx context.Context, cl client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
					if resource, ok := obj.(runtime.Object); ok && resource.GetObjectKind().GroupVersionKind().Kind == resources.ResourceTypeDeployment {
						return tt.applyErr
					}
					return cl.Apply(ctx, obj, opts...)
				}
			}
			cl := builder.WithInterceptorFuncs(funcs).Build()

			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			err := r.ensureDeployment(context.Background(), tt.falco)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)

			testutil.RequireCondition(t, tt.falco.Status.Conditions,
				commonv1alpha1.ConditionReconciled.String(),
				tt.wantConditionStatus, tt.wantConditionReason)
			assert.Empty(t, tt.falco.Status.Version, "nothing was deployed")
		})
	}
}
