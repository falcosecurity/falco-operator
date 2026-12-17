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

package managedfields

import (
	"slices"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// PruneEmptyFields removes empty maps, empty slices and nil values from the provided
// unstructured.Unstructured object. This is useful before comparison to avoid false positives.
// Zero values such as 0, "" and false are kept because they were set explicitly.
func PruneEmptyFields(u *unstructured.Unstructured) {
	pruneEmptyFields(u.Object)
}

// pruneEmptyFields recursively removes empty maps, empty slices and nil values from a map[string]any.
func pruneEmptyFields(m map[string]any) {
	for k, v := range m {
		switch val := v.(type) {
		case map[string]any:
			if len(val) == 0 {
				delete(m, k)
			} else {
				pruneEmptyFields(val)
				// Check if the map became empty after pruning
				if len(val) == 0 {
					delete(m, k)
				}
			}
		case []any:
			// First pass: prune all maps in the slice
			for i := range val {
				if subMap, ok := val[i].(map[string]any); ok {
					pruneEmptyFields(subMap)
				}
			}

			// Second pass: collect indices of empty maps to remove
			var emptyIndices []int
			for i := range val {
				if subMap, ok := val[i].(map[string]any); ok && len(subMap) == 0 {
					emptyIndices = append(emptyIndices, i)
				}
			}

			// Remove empty maps from slice (in reverse order to maintain correct indices)
			for _, v := range slices.Backward(emptyIndices) {
				idx := v
				val = append(val[:idx], val[idx+1:]...)
			}

			// Update the slice in the map if we removed items
			if len(emptyIndices) > 0 {
				m[k] = val
			}

			// Remove empty slices
			if len(val) == 0 {
				delete(m, k)
			}
		case nil:
			delete(m, k)
		}
	}
}
