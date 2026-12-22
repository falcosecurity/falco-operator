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

package common

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	yamlv3 "gopkg.in/yaml.v3"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

// JSONRawToYAML converts an apiextensionsv1.JSON field to a YAML string pointer.
// Returns nil if the field is nil or contains no data.
func JSONRawToYAML(raw *apiextensionsv1.JSON) (*string, error) {
	if raw == nil || len(raw.Raw) == 0 {
		return nil, nil
	}
	b, err := yaml.JSONToYAML(raw.Raw)
	if err != nil {
		return nil, err
	}
	s := string(b)
	return &s, nil
}

// YAMLToJSONRaw converts YAML data to an apiextensionsv1.JSON field, the inverse of JSONRawToYAML.
// Returns nil if the data holds no value: it is empty, or only a YAML null or comments.
// More than one document or a duplicate key is an error, since the conversion would drop part of the data.
func YAMLToJSONRaw(data []byte) (*apiextensionsv1.JSON, error) {
	document, err := singleDocument(data)
	if err != nil {
		return nil, err
	}
	rewritten, err := normalizeMappings(document)
	if err != nil {
		return nil, err
	}
	if rewritten {
		if data, err = yamlv3.Marshal(document); err != nil {
			return nil, err
		}
	}
	raw, err := yaml.YAMLToJSON(data)
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" {
		return nil, nil
	}
	return &apiextensionsv1.JSON{Raw: raw}, nil
}

// singleDocument parses data, and returns an error when it holds more than one YAML document.
func singleDocument(data []byte) (*yamlv3.Node, error) {
	decoder := yamlv3.NewDecoder(bytes.NewReader(data))
	document := &yamlv3.Node{}
	if err := decoder.Decode(document); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	switch err := decoder.Decode(&yamlv3.Node{}); {
	case errors.Is(err, io.EOF):
		return document, nil
	case err != nil:
		return nil, err
	default:
		return nil, errors.New("more than one YAML document")
	}
}

// normalizeMappings rejects duplicate keys, and moves the keys that precede a merge into it, so that they override the
// merged ones: "b: 2, <<: *x" becomes "<<: [{b: 2}, *x]". It reports whether it changed anything.
func normalizeMappings(node *yamlv3.Node) (rewritten bool, err error) {
	if node.Kind == yamlv3.MappingNode {
		seen := make(map[string]struct{}, len(node.Content)/2)
		mergeAt := 0
		for i := 0; i < len(node.Content); i += 2 {
			key := node.Content[i]
			if key.Kind != yamlv3.ScalarNode {
				continue
			}
			if _, ok := seen[key.Value]; ok {
				return false, fmt.Errorf("line %d: duplicate key %q", key.Line, key.Value)
			}
			seen[key.Value] = struct{}{}
			if key.Tag == "!!merge" {
				mergeAt = i
			}
		}
		if mergeAt > 0 {
			merged := node.Content[mergeAt+1 : mergeAt+2]
			if merged[0].Kind == yamlv3.SequenceNode {
				merged = merged[0].Content
			}
			preceding := &yamlv3.Node{Kind: yamlv3.MappingNode, Content: slices.Clone(node.Content[:mergeAt])}
			list := &yamlv3.Node{Kind: yamlv3.SequenceNode, Content: slices.Concat([]*yamlv3.Node{preceding}, merged)}
			node.Content = slices.Concat([]*yamlv3.Node{node.Content[mergeAt], list}, node.Content[mergeAt+2:])
			rewritten = true
		}
	}
	for _, child := range node.Content {
		childRewritten, err := normalizeMappings(child)
		if err != nil {
			return false, err
		}
		rewritten = rewritten || childRewritten
	}
	return rewritten, nil
}
