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

package instance

import (
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	instancev1alpha1 "github.com/falcosecurity/falco-operator/api/instance/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/compat"
	"github.com/falcosecurity/falco-operator/internal/pkg/image"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
)

// ResolveVersion determines the version to use for an instance controller.
// Resolution priority (highest wins):
//  1. PodTemplateSpec container image tag (if the main container is present), when the tag
//     identifies a version.
//  2. spec.version from the CR, when it identifies a version.
//  3. What the instance runs, when neither identifies a version: the tag or the digest of the
//     PodTemplateSpec container image, otherwise spec.version, which is then the tag deployed.
//  4. Default version from the instance defaults, when nothing is set.
//
// A version number identifies a version, and so does the "latest" tag, which official images
// keep on their latest release. Any other tag, or an image pinned by digest, does not tell which
// version the image holds: spec.version is then how the instance declares it. Without a
// declaration the result is not a version, and must not be taken for the default one: version
// dependent behavior then falls back to what every version supports.
func ResolveVersion(obj client.Object, defs *resources.InstanceDefaults) string {
	var version *string
	var podTemplateSpec *corev1.PodTemplateSpec

	switch o := obj.(type) {
	case *instancev1alpha1.Falco:
		version = o.Spec.Version
		podTemplateSpec = o.Spec.PodTemplateSpec
	case *instancev1alpha1.Component:
		version = o.Spec.Component.Version
		podTemplateSpec = o.Spec.PodTemplateSpec
	}

	var mainImage string
	if podTemplateSpec != nil {
		for i := range podTemplateSpec.Spec.Containers {
			if podTemplateSpec.Spec.Containers[i].Name == defs.ContainerName {
				mainImage = podTemplateSpec.Spec.Containers[i].Image
				break
			}
		}
	}
	tag := image.VersionFromImage(mainImage)
	declared := ""
	if version != nil {
		declared = *version
	}

	switch {
	case identifiesVersion(tag):
		return tag
	case identifiesVersion(declared):
		return declared
	case tag != "":
		return tag
	case image.DigestFromImage(mainImage) != "":
		return image.DigestFromImage(mainImage)
	case declared != "":
		return declared
	default:
		return defs.ImageTag
	}
}

// identifiesVersion reports whether an image tag or a declared version tells which version it is.
func identifiesVersion(value string) bool {
	return value == compat.FalcoLatestTag || compat.IsSemver(value)
}
