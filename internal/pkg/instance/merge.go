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
	"fmt"
	"maps"
	"slices"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/falcosecurity/falco-operator/internal/pkg/managedfields"
	"github.com/falcosecurity/falco-operator/internal/pkg/resources"
)

// MergeApplyConfiguration merges a base workload with user-defined overrides
// and normalizes its update strategy, returning the result as unstructured.
// Each explicitly overridden env entry replaces the default entry with that name.
// An overridden volume source, probe handler or mount subpath replaces the default one.
// The kind parameter must be an apps/v1 resource kind (e.g., "Deployment", "DaemonSet").
func MergeApplyConfiguration(kind string, baseResource runtime.Object, userOverrides *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	gvk := appsv1.SchemeGroupVersion.WithKind(kind)
	// Partial overrides and base objects may omit their type metadata. Set it on
	// copies so schema lookup does not mutate the caller's objects.
	base := baseResource
	if base.GetObjectKind().GroupVersionKind() != gvk {
		base = base.DeepCopyObject()
		base.GetObjectKind().SetGroupVersionKind(gvk)
	}
	user := userOverrides.DeepCopy()
	user.SetGroupVersionKind(gvk)

	result, err := managedfields.Merge(base, user)
	if err != nil {
		return nil, err
	}

	result.SetGroupVersionKind(gvk)

	if err := replaceEnvOverrides(result, user); err != nil {
		return nil, fmt.Errorf("replacing environment overrides: %w", err)
	}

	if err := removeReplacedAlternatives(result, user); err != nil {
		return nil, fmt.Errorf("removing replaced defaults: %w", err)
	}

	if err := enforceStrategyConstraints(result); err != nil {
		return nil, fmt.Errorf("enforcing strategy constraints: %w", err)
	}

	return result, nil
}

// replaceEnvOverrides keeps each explicit env entry whole: merging its fields can
// combine mutually exclusive sources or retain a default instead of an empty value.
// Both inputs have already passed schema validation in managedfields.Merge.
func replaceEnvOverrides(result, overrides *unstructured.Unstructured) error {
	for _, field := range []string{"containers", "initContainers"} {
		path := []string{"spec", "template", "spec", field}
		overrideContainers, found, err := unstructured.NestedSlice(overrides.Object, path...)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		containers, _, err := unstructured.NestedSlice(result.Object, path...)
		if err != nil {
			return err
		}
		for _, entry := range overrideContainers {
			container := entry.(map[string]any)
			env, _ := container["env"].([]any)
			if len(env) == 0 {
				continue
			}
			index := slices.IndexFunc(containers, func(entry any) bool {
				return entry.(map[string]any)["name"] == container["name"]
			})
			if index < 0 {
				return fmt.Errorf("merged %s missing container %q", field, container["name"])
			}
			byName := make(map[string]any, len(env))
			for _, entry := range env {
				name, ok := entry.(map[string]any)["name"].(string)
				if !ok {
					return fmt.Errorf("environment override in container %q requires a string name", container["name"])
				}
				byName[name] = entry
			}
			mergedEnv, _ := containers[index].(map[string]any)["env"].([]any)
			for i, entry := range mergedEnv {
				name, _ := entry.(map[string]any)["name"].(string)
				if override, ok := byName[name]; ok {
					mergedEnv[i] = override
				}
			}
		}
		if err := unstructured.SetNestedSlice(result.Object, containers, path...); err != nil {
			return err
		}
	}
	return nil
}

// removeReplacedAlternatives removes the default volume sources, probe handlers and mount subpaths
// replaced by an override of another type: Kubernetes accepts only one of each, and merging keeps both.
// Both inputs have already passed schema validation in managedfields.Merge.
func removeReplacedAlternatives(result, overrides *unstructured.Unstructured) error {
	path := []string{"spec", "template", "spec"}
	overrideSpec, found, err := unstructured.NestedMap(overrides.Object, path...)
	if err != nil || !found {
		return err
	}
	podSpec, _, err := unstructured.NestedMap(result.Object, path...)
	if err != nil {
		return err
	}

	forEachOverride(podSpec, overrideSpec, "volumes", "name", func(volume, override map[string]any) {
		// Every field of a volume other than its name is a source.
		keepOverriddenAlternative(volume, override, func(field string) bool { return field != "name" })
	})
	for _, field := range []string{"containers", "initContainers"} {
		forEachOverride(podSpec, overrideSpec, field, "name", func(container, override map[string]any) {
			for _, field := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
				probe, _ := container[field].(map[string]any)
				overrideProbe, _ := override[field].(map[string]any)
				keepOverriddenAlternative(probe, overrideProbe, func(field string) bool {
					return slices.Contains([]string{"exec", "grpc", "httpGet", "tcpSocket"}, field)
				})
			}
			forEachOverride(container, override, "volumeMounts", "mountPath", func(mount, override map[string]any) {
				keepOverriddenAlternative(mount, override, func(field string) bool {
					return field == "subPath" || field == "subPathExpr"
				})
			})
		})
	}

	return unstructured.SetNestedMap(result.Object, podSpec, path...)
}

// forEachOverride calls fn with each entry of the overrides list in field and the merged entry with the same key.
func forEachOverride(merged, overrides map[string]any, field, key string, fn func(merged, override map[string]any)) {
	mergedEntries, _ := merged[field].([]any)
	overrideEntries, _ := overrides[field].([]any)
	for _, entry := range overrideEntries {
		override, _ := entry.(map[string]any)
		index := slices.IndexFunc(mergedEntries, func(entry any) bool {
			candidate, ok := entry.(map[string]any)
			return ok && candidate[key] == override[key]
		})
		if index >= 0 {
			fn(mergedEntries[index].(map[string]any), override)
		}
	}
}

// keepOverriddenAlternative removes from merged the mutually exclusive fields that override does not set.
// It changes nothing when override sets none of them, so the default one is retained.
func keepOverriddenAlternative(merged, override map[string]any, isAlternative func(field string) bool) {
	isOverridden := func(field string) bool { return isAlternative(field) && override[field] != nil }
	if !slices.ContainsFunc(slices.Collect(maps.Keys(override)), isOverridden) {
		return
	}
	maps.DeleteFunc(merged, func(field string, _ any) bool { return isAlternative(field) && !isOverridden(field) })
}

// enforceStrategyConstraints enforces Kubernetes strategy field
// constraints on the merged apply configuration.
func enforceStrategyConstraints(obj *unstructured.Unstructured) error {
	switch obj.GetKind() {
	case resources.ResourceTypeDeployment:
		strategyType, found, err := unstructured.NestedString(obj.Object, "spec", "strategy", "type")
		if err != nil {
			return err
		}
		if found && strategyType == string(appsv1.RecreateDeploymentStrategyType) {
			unstructured.RemoveNestedField(obj.Object, "spec", "strategy", "rollingUpdate")
		}
	case resources.ResourceTypeDaemonSet:
		strategyType, found, err := unstructured.NestedString(obj.Object, "spec", "updateStrategy", "type")
		if err != nil {
			return err
		}
		if found && strategyType == string(appsv1.OnDeleteDaemonSetStrategyType) {
			unstructured.RemoveNestedField(obj.Object, "spec", "updateStrategy", "rollingUpdate")
		}
	}
	return nil
}
