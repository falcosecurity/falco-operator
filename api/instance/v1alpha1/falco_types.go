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

package v1alpha1

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

const (
	// DriverKindModernEBPF collects syscalls with the modern eBPF probe.
	DriverKindModernEBPF = "modern_ebpf"
	// DriverKindKmod collects syscalls with the Falco kernel module.
	DriverKindKmod = "kmod"
	// DriverKindNoDriver collects no syscalls, for plugin-only instances.
	DriverKindNoDriver = "nodriver"
)

// FalcoDriver selects how Falco collects syscalls.
type FalcoDriver struct {
	// Kind is the driver Falco uses. It sets engine.kind in the Falco configuration and limits the
	// host mounts and privileges of the Falco container to what that driver needs.
	// - "modern_ebpf": the modern eBPF probe.
	// - "kmod": the kernel module, which must already be loaded on the nodes.
	// - "nodriver": no syscalls, for plugin-only instances. Falco runs unprivileged and without host mounts.
	// +kubebuilder:validation:Enum=modern_ebpf;kmod;nodriver
	Kind string `json:"kind"`
}

// FalcoSpec defines the desired state of Falco.
type FalcoSpec struct {
	// Type specifies the type of Kubernetes resource to deploy Falco.
	// Allowed values: "DaemonSet" or "Deployment". Default value is DaemonSet.
	// +kubebuilder:validation:Enum=DaemonSet;Deployment
	// +optional
	Type *string `json:"type,omitempty"`

	// Replicas defines the number of replicas for the Deployment.
	// Required only when 'type' is "Deployment".
	// Default is 1.
	// +kubebuilder:validation:Minimum=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`

	// Version specifies the version of Falco to deploy.
	// - If specified, the operator will deploy the given version of Falco.
	//   Example: "0.39.2".
	// - If omitted, the operator will default to the latest upstream version of Falco
	//   available at the time the operator was released.
	// - The version string should match the format of Falco's official
	//   tags (https://github.com/falcosecurity/falco/releases), typically
	//   "major.minor.patch" (e.g., "0.39.2").
	// - When the Falco container runs an image whose tag is not a version number, or an image
	//   pinned by digest, the image is kept and this field declares the version of Falco it holds.
	// +optional
	Version *string `json:"version,omitempty"`

	// Driver selects the driver Falco uses, and with it the host access of the Falco container.
	// If omitted, a Deployment uses "nodriver". A DaemonSet uses the modern eBPF probe, privileged and
	// with every default host mount.
	// +optional
	Driver *FalcoDriver `json:"driver,omitempty"`

	// PodTemplateSpec contains the pod template specification for the Falco instance.
	// Users can customize metadata, initContainers, containers, volumes, tolerations, etc.
	// +optional
	PodTemplateSpec *corev1.PodTemplateSpec `json:"podTemplateSpec,omitempty"`

	// UpdateStrategy specifies the update strategy for the DaemonSet.
	// Only applicable when type is "DaemonSet".
	// +optional
	UpdateStrategy *appsv1.DaemonSetUpdateStrategy `json:"updateStrategy,omitempty"`

	// Strategy specifies the deployment strategy for the Deployment.
	// Only applicable when type is "Deployment".
	// +optional
	Strategy *appsv1.DeploymentStrategy `json:"strategy,omitempty"`
}

// FalcoStatus defines the observed state of Falco.
type FalcoStatus struct {
	// ResourceType is the resolved Kubernetes resource type (Deployment or DaemonSet).
	// +optional
	ResourceType string `json:"resourceType,omitempty"`
	// Version is the resolved version of Falco being deployed. It is updated once the workload is
	// applied, so while a change is refused it is still the version of the existing workload.
	// +optional
	Version string `json:"version,omitempty"`
	// Desired number of instances for the Falco deployment.
	// The total number of nodes that should be running the daemon pod (including nodes correctly running the daemon pod).
	// +optional
	DesiredReplicas int32 `json:"desiredReplicas,omitempty" protobuf:"varint,1,opt,name=desiredReplicas"`
	// Total number of available pods (ready for at least minReadySeconds) targeted by the deployment.
	// Or the number of nodes that should be running the  daemon pod and have one or more of the daemon pod running and
	// available (ready for at least spec.minReadySeconds)
	// +optional
	AvailableReplicas int32 `json:"availableReplicas,omitempty" protobuf:"varint,11,opt,name=availableReplicas"`

	// Total number of unavailable pods targeted by falco deployment/daemonset. This is the total number of
	// pods that are still required for the deployment to have 100% available capacity or the number of nodes
	// that should be running the daemon pod and have none of the daemon pod running and available. They may
	// either be pods that are running but not yet available or pods that still have not been created.
	// +optional
	UnavailableReplicas int32 `json:"unavailableReplicas,omitempty" protobuf:"varint,5,opt,name=unavailableReplicas"`

	// Conditions represent the latest available observations of the Falco instance's state.
	// +optional
	// +patchMergeKey=type
	// +patchStrategy=merge
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`
}

// +kubebuilder:resource:path=falcos,categories=instances,shortName="falco"
// +kubebuilder:printcolumn:name="Type",type="string",JSONPath=".status.resourceType",description="The type of Kubernetes resource to deploy Falco"
// +kubebuilder:printcolumn:name="Version",type="string",JSONPath=".status.version",description="The version of Falco"
// +kubebuilder:printcolumn:name="Desired",type="integer",JSONPath=".status.desiredReplicas",description="The desired number of replicas"
// +kubebuilder:printcolumn:name="Ready",type="integer",JSONPath=".status.availableReplicas",description="The number of ready replicas"
// +kubebuilder:printcolumn:name="Reconciled",type="string",JSONPath=".status.conditions[?(@.type == 'Reconciled')].status"
// +kubebuilder:printcolumn:name="Available",type="string",JSONPath=".status.conditions[?(@.type == 'Available')].status"
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// Falco is the Schema for the falcos API.
type Falco struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   FalcoSpec   `json:"spec,omitempty"`
	Status FalcoStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// FalcoList contains a list of Falco.
type FalcoList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Falco `json:"items"`
}
