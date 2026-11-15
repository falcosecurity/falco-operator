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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/builders"
	"github.com/falcosecurity/falco-operator/internal/pkg/common"
	"github.com/falcosecurity/falco-operator/internal/pkg/instance"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

const defaultName = "test"

func newMetacollectorComponent(name string) *instancev1alpha1.Component {
	return &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeMetacollector},
		},
	}
}

func newFalcosidekickComponent(name string) *instancev1alpha1.Component {
	return &instancev1alpha1.Component{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: testutil.TestNamespace,
		},
		Spec: instancev1alpha1.ComponentSpec{
			Component: instancev1alpha1.ComponentInfo{Type: instancev1alpha1.ComponentTypeFalcosidekick},
		},
	}
}

func TestReconcile_RBACConditionalCreation(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name                  string
		comp                  *instancev1alpha1.Component
		wantRoleExists        bool
		wantRoleBindingExists bool
		wantClusterRoleExists bool
		wantClusterRBExists   bool
		wantRoleRules         int
		wantClusterRoleRules  int
		wantErr               bool
		wantErrMsg            string
	}{
		{
			name:                  "metacollector gets ClusterRole but no Role",
			comp:                  newMetacollectorComponent("test-mc-rbac"),
			wantRoleExists:        false,
			wantRoleBindingExists: false,
			wantClusterRoleExists: true,
			wantClusterRBExists:   true,
			wantClusterRoleRules:  3,
		},
		{
			name:                  "falcosidekick gets Role but no ClusterRole",
			comp:                  newFalcosidekickComponent("test-sk-rbac"),
			wantRoleExists:        true,
			wantRoleBindingExists: true,
			wantClusterRoleExists: false,
			wantClusterRBExists:   false,
			wantRoleRules:         1,
		},
		{
			name: "unknown component type returns error",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent("test-unknown")
				c.Spec.Component.Type = "nonexistent"
				return c
			}(),
			wantErr:    true,
			wantErrMsg: "unknown instance type",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cl := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(tt.comp).WithStatusSubresource(tt.comp).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			_, err := r.Reconcile(context.Background(), reconcile.Request{
				NamespacedName: client.ObjectKeyFromObject(tt.comp),
			})

			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrMsg)
				return
			}
			require.NoError(t, err)

			// Verify Role.
			role := &rbacv1.Role{}
			roleErr := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.comp), role)
			if tt.wantRoleExists {
				require.NoError(t, roleErr, "Role should exist")
				assert.Len(t, role.Rules, tt.wantRoleRules)
			} else {
				assert.Error(t, roleErr, "Role should NOT exist")
			}

			// Verify RoleBinding.
			rb := &rbacv1.RoleBinding{}
			rbErr := cl.Get(context.Background(), client.ObjectKeyFromObject(tt.comp), rb)
			if tt.wantRoleBindingExists {
				require.NoError(t, rbErr, "RoleBinding should exist")
				require.Len(t, rb.Subjects, 1)
				assert.Equal(t, tt.comp.Name, rb.Subjects[0].Name)
			} else {
				assert.Error(t, rbErr, "RoleBinding should NOT exist")
			}

			// Verify ClusterRole.
			uniqueName := resources.GenerateUniqueName(tt.comp.Name, testutil.TestNamespace)
			cr := &rbacv1.ClusterRole{}
			crErr := cl.Get(context.Background(), client.ObjectKey{Name: uniqueName}, cr)
			if tt.wantClusterRoleExists {
				require.NoError(t, crErr, "ClusterRole should exist")
				assert.Len(t, cr.Rules, tt.wantClusterRoleRules)
			} else {
				assert.Error(t, crErr, "ClusterRole should NOT exist")
			}

			// Verify ClusterRoleBinding.
			crb := &rbacv1.ClusterRoleBinding{}
			crbErr := cl.Get(context.Background(), client.ObjectKey{Name: uniqueName}, crb)
			if tt.wantClusterRBExists {
				require.NoError(t, crbErr, "ClusterRoleBinding should exist")
			} else {
				assert.Error(t, crbErr, "ClusterRoleBinding should NOT exist")
			}
		})
	}
}

// TestReconcile_TypeChangeCleansUpStaleRBAC covers the namespaced RBAC cleanup on a component type
// change. The fake client does not record managed fields, so the cleanup of the cluster-scoped RBAC is
// covered by TestReconcile_TypeChangeDeletesStaleRBAC instead.
func TestReconcile_TypeChangeCleansUpStaleRBAC(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	uniqueName := resources.GenerateUniqueName(defaultName, testutil.TestNamespace)

	tests := []struct {
		name                  string
		fromType              instancev1alpha1.ComponentType
		toType                instancev1alpha1.ComponentType
		existing              []client.Object
		deleteErr             error
		wantErr               string
		wantRoleExists        bool
		wantClusterRoleExists bool
	}{
		{
			name:                  "falcosidekick to metacollector deletes the Role and RoleBinding",
			fromType:              instancev1alpha1.ComponentTypeFalcosidekick,
			toType:                instancev1alpha1.ComponentTypeMetacollector,
			wantClusterRoleExists: true,
		},
		{
			name:     "falcosidekick to falcosidekick-ui deletes the Role and RoleBinding",
			fromType: instancev1alpha1.ComponentTypeFalcosidekick,
			toType:   instancev1alpha1.ComponentTypeFalcosidekickUI,
		},
		{
			name:   "keeps RBAC resources not generated for the Component",
			toType: instancev1alpha1.ComponentTypeFalcosidekickUI,
			existing: []client.Object{
				builders.NewRole().WithName(defaultName).WithNamespace(testutil.TestNamespace).Build(),
				builders.NewRoleBinding().WithName(defaultName).WithNamespace(testutil.TestNamespace).Build(),
				builders.NewClusterRole().WithName(uniqueName).Build(),
				builders.NewClusterRoleBinding().WithName(uniqueName).Build(),
			},
			wantRoleExists:        true,
			wantClusterRoleExists: true,
		},
		{
			name:                  "returns error when deleting a stale resource fails",
			fromType:              instancev1alpha1.ComponentTypeFalcosidekick,
			toType:                instancev1alpha1.ComponentTypeMetacollector,
			deleteErr:             fmt.Errorf("injected delete error"),
			wantErr:               "unable to delete stale RoleBinding",
			wantRoleExists:        true,
			wantClusterRoleExists: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			comp := newMetacollectorComponent(defaultName)
			builder := fake.NewClientBuilder().WithScheme(scheme).
				WithObjects(append(tt.existing, comp)...).WithStatusSubresource(comp)
			if tt.deleteErr != nil {
				builder = builder.WithInterceptorFuncs(interceptor.Funcs{
					Delete: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						return tt.deleteErr
					},
				})
			}
			cl := builder.Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(100))
			req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(comp)}

			setType := func(componentType instancev1alpha1.ComponentType) {
				t.Helper()
				current := &instancev1alpha1.Component{}
				require.NoError(t, cl.Get(ctx, req.NamespacedName, current))
				current.Spec.Component.Type = componentType
				require.NoError(t, cl.Update(ctx, current))
			}

			if tt.fromType != "" {
				setType(tt.fromType)
				_, err := r.Reconcile(ctx, req)
				require.NoError(t, err)
			}

			setType(tt.toType)
			_, err := r.Reconcile(ctx, req)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
			} else {
				require.NoError(t, err)
			}

			exists := func(key client.ObjectKey, obj client.Object) bool {
				t.Helper()
				err := cl.Get(ctx, key, obj)
				if err != nil {
					require.True(t, k8serrors.IsNotFound(err), "unexpected error: %v", err)
				}
				return err == nil
			}
			namespacedKey := client.ObjectKey{Name: defaultName, Namespace: testutil.TestNamespace}
			clusterKey := client.ObjectKey{Name: uniqueName}
			assert.Equal(t, tt.wantRoleExists, exists(namespacedKey, &rbacv1.Role{}), "Role")
			assert.Equal(t, tt.wantRoleExists, exists(namespacedKey, &rbacv1.RoleBinding{}), "RoleBinding")
			assert.Equal(t, tt.wantClusterRoleExists, exists(clusterKey, &rbacv1.ClusterRole{}), "ClusterRole")
			assert.Equal(t, tt.wantClusterRoleExists, exists(clusterKey, &rbacv1.ClusterRoleBinding{}), "ClusterRoleBinding")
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
			comp := newMetacollectorComponent("test-mc")
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(comp)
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
			recorder := events.NewFakeRecorder(10)

			err := instance.EnsureResource(context.Background(), cl, recorder, comp, fieldManager,
				resources.GenerateServiceAccount(comp),
				instance.GenerateOptions{SetControllerRef: true, IsClusterScoped: false},
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestEnsureFinalizer(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name        string
		comp        *instancev1alpha1.Component
		patchErr    error
		wantUpdated bool
		wantErr     string
	}{
		{
			name:        "adds finalizer when not present",
			comp:        newMetacollectorComponent(defaultName),
			wantUpdated: true,
		},
		{
			name: "no-op when finalizer already present",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent(defaultName)
				c.Finalizers = []string{finalizer}
				return c
			}(),
			wantUpdated: false,
		},
		{
			name:     "returns error when patch fails",
			comp:     newMetacollectorComponent(defaultName),
			patchErr: fmt.Errorf("injected patch error"),
			wantErr:  "injected patch error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.comp)
			if tt.patchErr != nil {
				builder = builder.WithInterceptorFuncs(interceptor.Funcs{
					Patch: func(ctx context.Context, cl client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
						return tt.patchErr
					},
				})
			}
			cl := builder.Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			updated, err := r.ensureFinalizer(context.Background(), tt.comp)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.False(t, updated)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantUpdated, updated)

			fetched := &instancev1alpha1.Component{}
			err = cl.Get(context.Background(), client.ObjectKeyFromObject(tt.comp), fetched)
			require.NoError(t, err)
			assert.Contains(t, fetched.Finalizers, finalizer)
		})
	}
}

func TestHandleDeletion(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	now := metav1.Now()

	withFinalizer := func() *instancev1alpha1.Component {
		c := newMetacollectorComponent(defaultName)
		c.Finalizers = []string{finalizer}
		return c
	}
	withFinalizerAndDeletion := func() *instancev1alpha1.Component {
		c := withFinalizer()
		c.DeletionTimestamp = &now
		return c
	}
	withDeletionOnly := func() *instancev1alpha1.Component {
		c := newMetacollectorComponent(defaultName)
		c.DeletionTimestamp = &now
		return c
	}

	tests := []struct {
		name                   string
		comp                   *instancev1alpha1.Component
		createClusterResources bool
		skipCompInClient       bool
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
			comp:                   withFinalizer(),
			createClusterResources: true,
			wantHandled:            false,
			wantFinalizerPresent:   true,
			wantClusterResExist:    true,
		},
		{
			name:                   "handles deletion when cluster resources do not exist",
			comp:                   withFinalizerAndDeletion(),
			createClusterResources: false,
			wantHandled:            true,
			wantFinalizerPresent:   false,
			wantClusterResExist:    false,
		},
		{
			name:                   "removes cluster resources and finalizer during deletion",
			comp:                   withFinalizerAndDeletion(),
			createClusterResources: true,
			wantHandled:            true,
			wantFinalizerPresent:   false,
			wantClusterResExist:    false,
		},
		{
			name:                 "returns early when deleted without finalizer",
			comp:                 withDeletionOnly(),
			skipCompInClient:     true,
			wantHandled:          true,
			wantFinalizerPresent: false,
			wantClusterResExist:  false,
		},
		{
			name:         "returns error when ClusterRoleBinding deletion fails",
			comp:         withFinalizerAndDeletion(),
			crbDeleteErr: fmt.Errorf("injected delete error"),
			wantErr:      "injected delete error",
		},
		{
			name:        "returns error when ClusterRole deletion fails",
			comp:        withFinalizerAndDeletion(),
			crDeleteErr: fmt.Errorf("injected delete error"),
			wantErr:     "injected delete error",
		},
		{
			name:     "returns error when finalizer removal patch fails",
			comp:     withFinalizerAndDeletion(),
			patchErr: fmt.Errorf("injected patch error"),
			wantErr:  "injected patch error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var objs []client.Object
			if !tt.skipCompInClient {
				objs = append(objs, tt.comp)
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

			handled, err := r.handleDeletion(context.Background(), tt.comp)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.False(t, handled)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.wantHandled, handled)

			if tt.wantFinalizerPresent {
				assert.Contains(t, tt.comp.Finalizers, finalizer)
			} else {
				assert.NotContains(t, tt.comp.Finalizers, finalizer)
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
		comp                *instancev1alpha1.Component
		defs                *resources.InstanceDefaults
		workload            client.Object
		wantDesired         int32
		wantAvailable       int32
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
		wantEventMessage    string
	}{
		{
			name: "deployment available — applies status and emits event",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent(defaultName)
				c.Spec.Replicas = new(int32(2))
				return c
			}(),
			defs: resources.MetacollectorDefaults,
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
			name: "replicas unset — desired replicas fall back to the component type default",
			comp: newFalcosidekickComponent(defaultName),
			defs: resources.FalcosidekickDefaults,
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
			name: "replicas unset — unavailable until the component type default is ready",
			comp: newFalcosidekickComponent(defaultName),
			defs: resources.FalcosidekickDefaults,
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: testutil.TestNamespace},
				Status:     appsv1.DeploymentStatus{ReadyReplicas: 1, AvailableReplicas: 1, UnavailableReplicas: 1},
			},
			wantDesired: 2, wantAvailable: 1,
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonDeploymentUnavailable,
			wantEventMessage:    instance.MessageDeploymentUnavailable,
		},
		{
			name: "replicas and defaults unset — falls back to one replica without panicking",
			comp: newFalcosidekickComponent(defaultName),
			defs: nil,
			workload: &appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: "test", Namespace: testutil.TestNamespace},
				Status:     appsv1.DeploymentStatus{ReadyReplicas: 1, AvailableReplicas: 1},
			},
			wantDesired: 1, wantAvailable: 1,
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonDeploymentAvailable,
			wantEventMessage:    instance.MessageDeploymentAvailable,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := []client.Object{tt.comp}
			if tt.workload != nil {
				objs = append(objs, tt.workload)
			}
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).WithStatusSubresource(tt.comp).Build()
			recorder := events.NewFakeRecorder(10)
			r := NewReconciler(cl, scheme, recorder)

			err := r.computeAvailableCondition(context.Background(), tt.comp, tt.defs)
			require.NoError(t, err)

			assert.Equal(t, tt.wantDesired, tt.comp.Status.DesiredReplicas)
			assert.Equal(t, tt.wantAvailable, tt.comp.Status.AvailableReplicas)

			testutil.RequireCondition(t, tt.comp.Status.Conditions,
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

func TestEnsureDeployment(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	defs := resources.MetacollectorDefaults

	tests := []struct {
		name                string
		comp                *instancev1alpha1.Component
		existingObjs        []client.Object
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
		wantImage           string
		wantStrategyType    appsv1.DeploymentStrategyType
	}{
		{
			name:                "creates deployment with default values",
			comp:                newMetacollectorComponent("test-mc"),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantImage:           defs.ImageName.Ref(defs.ImageTag),
			wantStrategyType:    appsv1.RollingUpdateDeploymentStrategyType,
		},
		{
			name: "creates deployment with custom version",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent("test-mc")
				c.Spec.Component.Version = new("0.2.0")
				return c
			}(),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantImage:           defs.ImageName.Ref("0.2.0"),
			wantStrategyType:    appsv1.RollingUpdateDeploymentStrategyType,
		},
		{
			name: "creates deployment with Recreate strategy",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent("test-mc")
				c.Spec.Strategy = &appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType}
				return c
			}(),
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceCreated,
			wantImage:           defs.ImageName.Ref(defs.ImageTag),
			wantStrategyType:    appsv1.RecreateDeploymentStrategyType,
		},
		{
			name: "updates existing deployment",
			comp: func() *instancev1alpha1.Component {
				c := newMetacollectorComponent("test-mc")
				c.Spec.Component.Version = new("0.3.0")
				return c
			}(),
			existingObjs: []client.Object{
				builders.NewDeployment().WithName("test-mc").WithNamespace(testutil.TestNamespace).
					WithSelector(map[string]string{
						"app.kubernetes.io/name":     "test-mc",
						"app.kubernetes.io/instance": "test-mc",
					}).
					AddContainer(&corev1.Container{
						Name:  defs.ContainerName,
						Image: defs.ImageName.Ref(defs.ImageTag),
					}).Build(),
			},
			wantConditionStatus: metav1.ConditionTrue,
			wantConditionReason: instance.ReasonResourceUpdated,
			wantImage:           defs.ImageName.Ref("0.3.0"),
			wantStrategyType:    appsv1.RollingUpdateDeploymentStrategyType,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := append([]client.Object{tt.comp}, tt.existingObjs...)
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			err := r.ensureDeployment(context.Background(), tt.comp, defs)
			require.NoError(t, err)

			testutil.RequireCondition(t, tt.comp.Status.Conditions,
				commonv1alpha1.ConditionReconciled.String(),
				tt.wantConditionStatus, tt.wantConditionReason)

			dep := &appsv1.Deployment{}
			require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(tt.comp), dep))
			require.NotEmpty(t, dep.Spec.Template.Spec.Containers)
			assert.Equal(t, tt.wantImage, dep.Spec.Template.Spec.Containers[0].Image)
			assert.Equal(t, tt.wantStrategyType, dep.Spec.Strategy.Type)
			require.Len(t, dep.GetOwnerReferences(), 1)
			assert.Equal(t, tt.comp.Name, dep.GetOwnerReferences()[0].Name)
		})
	}
}

// TestEnsureDeploymentWithCustomPodTemplateSpec verifies container merge -- structurally
// different assertions (iterating containers) from the table-driven TestEnsureDeployment.
func TestEnsureDeploymentWithCustomPodTemplateSpec(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	defs := resources.MetacollectorDefaults
	comp := newMetacollectorComponent("test-mc")
	comp.Spec.PodTemplateSpec = &corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: defs.ContainerName, Image: "custom-image:latest"}},
		},
	}
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(comp).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	require.NoError(t, r.ensureDeployment(context.Background(), comp, defs))

	dep := &appsv1.Deployment{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(comp), dep))

	foundCustomContainer := false
	for _, c := range dep.Spec.Template.Spec.Containers {
		if c.Image == "custom-image:latest" {
			foundCustomContainer = true
			break
		}
	}
	assert.True(t, foundCustomContainer, "Deployment should contain user-specified container image")
}

func TestEnsureDeploymentApplyConfigError(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	invalidDefs := &resources.InstanceDefaults{ResourceType: "InvalidType"}
	comp := newMetacollectorComponent("test-mc")
	cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(comp).Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	err := r.ensureDeployment(context.Background(), comp, invalidDefs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported resource type")
	testutil.RequireCondition(t, comp.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionFalse, instance.ReasonApplyConfigurationError)
}

func TestEnsureDeploymentErrors(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	defs := resources.MetacollectorDefaults

	tests := []struct {
		name                string
		comp                *instancev1alpha1.Component
		existingDeployment  bool
		getErr              error
		applyErr            error
		wantErr             string
		wantConditionStatus metav1.ConditionStatus
		wantConditionReason string
	}{
		{
			name:                "returns error when fetching existing resource fails",
			comp:                newMetacollectorComponent("test-mc"),
			getErr:              fmt.Errorf("injected get error"),
			wantErr:             "injected get error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonExistingResourceError,
		},
		{
			name:                "returns error when Apply fails on create",
			comp:                newMetacollectorComponent("test-mc"),
			applyErr:            fmt.Errorf("injected apply error"),
			wantErr:             "injected apply error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonApplyPatchErrorOnCreate,
		},
		{
			name:                "returns error when Apply fails on update",
			comp:                newMetacollectorComponent("test-mc"),
			existingDeployment:  true,
			applyErr:            fmt.Errorf("injected apply error"),
			wantErr:             "injected apply error",
			wantConditionStatus: metav1.ConditionFalse,
			wantConditionReason: instance.ReasonApplyPatchErrorOnUpdate,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(tt.comp)
			if tt.existingDeployment {
				builder = builder.WithObjects(
					builders.NewDeployment().WithName("test-mc").WithNamespace(testutil.TestNamespace).
						WithSelector(map[string]string{
							"app.kubernetes.io/name":     "test-mc",
							"app.kubernetes.io/instance": "test-mc",
						}).
						AddContainer(&corev1.Container{
							Name: defs.ContainerName, Image: "old:version",
						}).Build(),
				)
			}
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

			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

			err := r.ensureDeployment(context.Background(), tt.comp, defs)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)

			testutil.RequireCondition(t, tt.comp.Status.Conditions,
				commonv1alpha1.ConditionReconciled.String(),
				tt.wantConditionStatus, tt.wantConditionReason)
		})
	}
}

func TestPatchStatus(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)
	comp := newMetacollectorComponent("test-mc")
	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(comp).
		WithStatusSubresource(comp).
		Build()
	r := NewReconciler(cl, scheme, events.NewFakeRecorder(10))

	fetched := &instancev1alpha1.Component{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(comp), fetched))

	fetched.Status.Conditions = []metav1.Condition{
		common.NewReconciledCondition(metav1.ConditionTrue,
			instance.ReasonResourceCreated, instance.MessageResourceCreated, fetched.Generation),
	}
	fetched.Status.DesiredReplicas = 1
	fetched.Status.AvailableReplicas = 1

	require.NoError(t, r.patchStatus(context.Background(), fetched))

	obj := &instancev1alpha1.Component{}
	require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(comp), obj))
	testutil.RequireCondition(t, obj.Status.Conditions,
		commonv1alpha1.ConditionReconciled.String(),
		metav1.ConditionTrue, instance.ReasonResourceCreated)
	assert.Equal(t, int32(1), obj.Status.DesiredReplicas)
	assert.Equal(t, int32(1), obj.Status.AvailableReplicas)
}

// TestReconcileLabelExclusion verifies the contract of the label filter: keys
// propagated from the Component resource's metadata are dropped from generated
// resources (cluster-scoped, workload metadata and pod template), pod selector
// labels are always preserved, and the Component resource itself is never mutated.
func TestReconcileLabelExclusion(t *testing.T) {
	scheme := testutil.Scheme(t, instancev1alpha1.AddToScheme)

	tests := []struct {
		name        string
		crLabels    map[string]string
		excluded    []string
		wantAbsent  []string
		wantPodTmpl map[string]string
		wantCRKeeps []string
	}{
		{
			name:        "tracking label is not propagated, benign label is",
			crLabels:    map[string]string{"argocd.argoproj.io/instance": "tracked", "team": "secops"},
			excluded:    []string{"argocd.argoproj.io/instance"},
			wantAbsent:  []string{"argocd.argoproj.io/instance"},
			wantPodTmpl: map[string]string{"team": "secops", "app.kubernetes.io/name": "test-mc", "app.kubernetes.io/instance": "test-mc"},
			wantCRKeeps: []string{"argocd.argoproj.io/instance"},
		},
		{
			name:        "excluding a selector key still preserves it in the pod template",
			crLabels:    map[string]string{"app.kubernetes.io/instance": "custom", "app.kubernetes.io/version": "1.0", "team": "secops"},
			excluded:    []string{"app.kubernetes.io/*"},
			wantAbsent:  []string{"app.kubernetes.io/version"},
			wantPodTmpl: map[string]string{"team": "secops", "app.kubernetes.io/name": "test-mc", "app.kubernetes.io/instance": "test-mc"},
		},
		{
			name:     "disabled filter propagates labels unchanged",
			crLabels: map[string]string{"argocd.argoproj.io/instance": "tracked"},
			excluded: nil,
			wantPodTmpl: map[string]string{
				"argocd.argoproj.io/instance": "tracked",
				"app.kubernetes.io/name":      "test-mc",
				"app.kubernetes.io/instance":  "test-mc",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comp := newMetacollectorComponent("test-mc")
			comp.Labels = tt.crLabels
			// Pre-set the finalizer so Reconcile proceeds past ensureFinalizer in one pass.
			comp.Finalizers = []string{finalizer}
			cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(comp).
				WithStatusSubresource(comp).Build()
			r := NewReconciler(cl, scheme, events.NewFakeRecorder(10),
				WithLabelFilter(instance.NewLabelFilter(tt.excluded)))

			_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(comp)})
			require.NoError(t, err)

			dep := &appsv1.Deployment{}
			require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(comp), dep))
			cr := &rbacv1.ClusterRole{}
			require.NoError(t, cl.Get(context.Background(),
				client.ObjectKey{Name: resources.GenerateUniqueName(comp.Name, comp.Namespace)}, cr))

			for _, k := range tt.wantAbsent {
				assert.NotContains(t, cr.Labels, k, "ClusterRole must not carry %s", k)
				assert.NotContains(t, dep.Labels, k, "Deployment metadata must not carry %s", k)
				assert.NotContains(t, dep.Spec.Template.Labels, k, "pod template must not carry %s", k)
			}
			for k, v := range tt.wantPodTmpl {
				assert.Equal(t, v, dep.Spec.Template.Labels[k], "pod template label %s", k)
			}

			// The pod template must always remain a superset of the immutable selector.
			require.NotEmpty(t, dep.Spec.Selector.MatchLabels)
			for k, v := range dep.Spec.Selector.MatchLabels {
				assert.Equal(t, v, dep.Spec.Template.Labels[k], "pod template must satisfy selector key %s", k)
			}

			// The Component resource itself must keep its labels (filter is in-memory only).
			srv := &instancev1alpha1.Component{}
			require.NoError(t, cl.Get(context.Background(), client.ObjectKeyFromObject(comp), srv))
			for _, k := range tt.wantCRKeeps {
				assert.Contains(t, srv.Labels, k, "Component resource must retain %s", k)
			}
		})
	}
}
