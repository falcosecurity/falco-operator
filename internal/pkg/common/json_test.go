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
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

func TestJSONRawToYAML(t *testing.T) {
	tests := []struct {
		name    string
		raw     *apiextensionsv1.JSON
		want    *string
		wantErr bool
	}{
		{
			name: "nil input returns nil",
			raw:  nil,
			want: nil,
		},
		{
			name: "empty raw bytes returns nil",
			raw:  &apiextensionsv1.JSON{Raw: []byte{}},
			want: nil,
		},
		{
			name: "valid JSON object is converted to YAML",
			raw:  &apiextensionsv1.JSON{Raw: []byte(`{"key":"value"}`)},
			want: new("key: value\n"),
		},
		{
			name:    "invalid JSON returns error",
			raw:     &apiextensionsv1.JSON{Raw: []byte(`{invalid`)},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := JSONRawToYAML(tt.raw)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want == nil {
				if got != nil {
					t.Errorf("expected nil, got %q", *got)
				}
				return
			}
			if got == nil {
				t.Fatal("expected non-nil result, got nil")
			}
			if *got != *tt.want {
				t.Errorf("got %q, want %q", *got, *tt.want)
			}
		})
	}
}

func TestYAMLToJSONRaw(t *testing.T) {
	tests := []struct {
		name    string
		data    string
		want    *apiextensionsv1.JSON
		wantErr bool
	}{
		{
			name: "empty data returns nil",
			data: "",
			want: nil,
		},
		{
			name: "null returns nil",
			data: "null\n",
			want: nil,
		},
		{
			name: "only comments returns nil",
			data: "# nothing here\n",
			want: nil,
		},
		{
			name: "nested YAML object is converted to JSON",
			data: "label_max_len: 100\nengines:\n  docker:\n    enabled: false\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"engines":{"docker":{"enabled":false}},"label_max_len":100}`)},
		},
		{
			name: "scalar is converted to JSON",
			data: "some-init-string",
			want: &apiextensionsv1.JSON{Raw: []byte(`"some-init-string"`)},
		},
		{
			name: "a single document may start with a separator",
			data: "---\nkey: value\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"key":"value"}`)},
		},
		{
			name: "large integers keep every digit",
			data: "id: 9007199254740993\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"id":9007199254740993}`)},
		},
		{
			name:    "a second document returns error",
			data:    "a: 1\n---\nb: 2\n",
			wantErr: true,
		},
		{
			name:    "a document after one holding only comments returns error",
			data:    "---\n# comment\n---\na: 1\n",
			wantErr: true,
		},
		{
			name: "a key after a merge overrides the merged one",
			data: "a: &x {b: 1, d: 3}\nc:\n  <<: *x\n  b: 2\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"a":{"b":1,"d":3},"c":{"b":2,"d":3}}`)},
		},
		{
			name: "a key before a merge overrides the merged one too",
			data: "a: &x {b: 1, d: 3}\nc:\n  b: 2\n  e: yes\n  f: \"yes\"\n  <<: *x\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"a":{"b":1,"d":3},"c":{"b":2,"d":3,"e":true,"f":"yes"}}`)},
		},
		{
			name: "the first of several merges wins",
			data: "a: &x {b: 1}\nz: &z {b: 3, d: 4}\nc:\n  <<: [*x, *z]\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"a":{"b":1},"c":{"b":1,"d":4},"z":{"b":3,"d":4}}`)},
		},
		{
			name: "a merge can use an anchor of its own mapping",
			data: "base: &x {b: 1, c: 1}\n<<: *x\nc: 2\n",
			want: &apiextensionsv1.JSON{Raw: []byte(`{"b":1,"base":{"b":1,"c":1},"c":2}`)},
		},
		{
			name: "a merge list after the keys it uses and overrides",
			data: "b: 0\nbase: &x {b: 1, c: 1}\nmore: &m {d: *x}\n<<: [*m, *x]\nlast: *m\n",
			want: &apiextensionsv1.JSON{Raw: []byte(
				`{"b":0,"base":{"b":1,"c":1},"c":1,"d":{"b":1,"c":1},"last":{"d":{"b":1,"c":1}},"more":{"d":{"b":1,"c":1}}}`)},
		},
		{
			name:    "duplicate key next to a merge returns error",
			data:    "a: &x {b: 1}\nc:\n  <<: *x\n  b: 2\n  b: 3\n",
			wantErr: true,
		},
		{
			name:    "duplicate key in a list item returns error",
			data:    "a:\n  - b: 1\n    b: 2\n",
			wantErr: true,
		},
		{
			name:    "keys that are the same in JSON return error",
			data:    "1: a\n\"1\": b\n",
			wantErr: true,
		},
		{
			name:    "duplicate key returns error",
			data:    "a: 1\na: 2\n",
			wantErr: true,
		},
		{
			name:    "invalid YAML returns error",
			data:    "key: [unterminated",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := YAMLToJSONRaw([]byte(tt.data))
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.want == nil {
				if got != nil {
					t.Errorf("expected nil, got %s", got.Raw)
				}
				return
			}
			if got == nil {
				t.Fatal("expected non-nil result, got nil")
			}
			if !bytes.Equal(got.Raw, tt.want.Raw) {
				t.Errorf("got %s, want %s", got.Raw, tt.want.Raw)
			}
		})
	}
}
