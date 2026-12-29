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

// Package fake provides test helpers for the artifact cache.
package fake

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
)

// WriteBlob puts content in the artifact cache at blobPath, a path from artifactcache.BlobPath, with
// perm recorded for it, in place of what is there. It records no reference to the blob: Reference does.
func WriteBlob(blobPath string, content []byte, perm fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(blobPath, content, 0o600); err != nil {
		return err
	}
	return artifactcache.WritePerm(blobPath, perm)
}

// Reference records in cache that the artifact (artifactType, namespace, name, platformKey) resolves
// to the blob at blobPath, as pulling it would. The blob must be there: WriteBlob puts it.
func Reference(cache *artifactcache.Cache, artifactType, namespace, name, platformKey, blobPath string) error {
	return cache.Ensure(artifactType, namespace, name, platformKey, blobPath, 0, func(io.Writer) error {
		return fmt.Errorf("no blob at %s", blobPath)
	})
}
