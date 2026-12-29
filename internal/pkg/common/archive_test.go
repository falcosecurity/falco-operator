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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

func TestExtractSingleFileFromTarGz(t *testing.T) {
	tests := []struct {
		name     string
		entries  []testio.TarEntry
		wantData string
		wantErr  string
	}{
		{
			name: "extracts the only regular file",
			entries: []testio.TarEntry{
				{Name: "rules.yaml", Body: "rules-content"},
			},
			wantData: "rules-content",
		},
		{
			name: "allows directory packaging around the single regular file",
			entries: []testio.TarEntry{
				{Name: "rules", Type: tar.TypeDir},
				{Name: "rules/falco_rules.yaml", Body: "packaged-rules"},
			},
			wantData: "packaged-rules",
		},
		{
			name: "rejects archives without regular files",
			entries: []testio.TarEntry{
				{Name: "rules", Type: tar.TypeDir},
			},
			wantErr: "no regular file found",
		},
		{
			name: "rejects archives with multiple regular files",
			entries: []testio.TarEntry{
				{Name: "rules.yaml", Body: "first"},
				{Name: "extra.yaml", Body: "second"},
			},
			wantErr: "multiple regular files",
		},
		{
			name: "rejects symbolic links",
			entries: []testio.TarEntry{
				{Name: "rules.yaml", Type: tar.TypeSymlink, Linkname: "target.yaml"},
			},
			wantErr: "symbolic links are not allowed",
		},
		{
			name: "rejects hard links",
			entries: []testio.TarEntry{
				{Name: "rules.yaml", Type: tar.TypeLink, Linkname: "target.yaml"},
			},
			wantErr: "hard links are not allowed",
		},
		{
			name: "rejects relative path escapes",
			entries: []testio.TarEntry{
				{Name: "../rules.yaml", Body: "bad"},
			},
			wantErr: "not allowed relative path",
		},
		{
			name: "rejects absolute paths",
			entries: []testio.TarEntry{
				{Name: "/rules.yaml", Body: "bad"},
			},
			wantErr: "absolute path",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var file strings.Builder
			err := ExtractSingleFileFromTarGz(context.Background(), &file, bytes.NewReader(testio.TarGz(tt.entries...)))
			if tt.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tt.wantErr, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if file.String() != tt.wantData {
				t.Fatalf("got data %q, want %q", file.String(), tt.wantData)
			}
		})
	}
}

func TestExtractSingleFileFromTarGz_FailsWhenTheFileCannotBeWritten(t *testing.T) {
	archive := bytes.NewReader(testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "plugin"}))

	err := ExtractSingleFileFromTarGz(t.Context(), testio.FullWriter{}, archive)

	if !errors.Is(err, testio.ErrFull) {
		t.Fatalf("got %v, want the error of the writer", err)
	}
}

func TestExtractSingleFileFromTarGz_StopsWhenInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	archive := bytes.NewReader(testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "plugin"}))

	err := ExtractSingleFileFromTarGz(ctx, io.Discard, archive)

	if err == nil || err.Error() != "interrupted" {
		t.Fatalf("got %v, want interrupted", err)
	}
}

func TestExtractSingleFileFromTarGz_RejectsEntryThatIsNoFile(t *testing.T) {
	archive := testio.TarGz(
		testio.TarEntry{Name: "pipe", Type: tar.TypeFifo},
		testio.TarEntry{Name: "rules.yaml", Body: "rules"},
	)
	err := ExtractSingleFileFromTarGz(t.Context(), io.Discard, bytes.NewReader(archive))
	if err == nil || !strings.Contains(err.Error(), "uknown type") {
		t.Fatalf("got %v, want the entry refused", err)
	}
}

// An archive made of a directory's content starts with an entry for the directory itself.
func TestExtractSingleFileFromTarGz_AcceptsLeadingDirectoryEntry(t *testing.T) {
	archive := testio.TarGz(
		testio.TarEntry{Name: "./", Type: tar.TypeDir},
		testio.TarEntry{Name: "./rules.yaml", Body: "rules"},
	)
	var file bytes.Buffer
	if err := ExtractSingleFileFromTarGz(t.Context(), &file, bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	if file.String() != "rules" {
		t.Fatalf("got %q", file.String())
	}
}
