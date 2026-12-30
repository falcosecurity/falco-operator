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

package artifactcache

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// store puts content in the cache as Ensure does, without a reference to it.
func store(blobPath string, content []byte, perm fs.FileMode) error {
	return storeIn(NewCache(""), blobPath, content, perm)
}

// reference records in cache that an artifact of namespace "ns" resolves to the blob at blobPath,
// which must be there.
func reference(cache *Cache, artifactType, name, platformKey, blobPath string) error {
	return cache.Ensure(artifactType, "ns", name, platformKey, blobPath, 0, func(io.Writer) error {
		return fmt.Errorf("no blob at %s", blobPath)
	})
}

func storeIn(cache *Cache, blobPath string, content []byte, perm fs.FileMode) error {
	return cache.fetchBlob(blobPath, perm, func(dst io.Writer) error {
		_, err := dst.Write(content)
		return err
	}, func() error { return nil })
}

func TestBlobPath(t *testing.T) {
	tests := []struct {
		name         string
		cacheDir     string
		artifactType string
		ref          string
		digest       string
		goos, goarch string
		want         string
	}{
		{
			name:         "platform-specific artifact includes os/arch suffix",
			cacheDir:     "cache",
			artifactType: "Plugin",
			ref:          "ghcr.io/falcosecurity/plugins/json:0.7.0",
			digest:       "sha256:abcdef",
			goos:         "linux",
			goarch:       "amd64",
			want: filepath.Join("cache", "blobs", "plugin",
				"ghcr.io-falcosecurity-plugins-json-0.7.0", "sha256-abcdef-linux-amd64"),
		},
		{
			name:         "platform-agnostic artifact has no os/arch suffix",
			cacheDir:     "cache",
			artifactType: "Rulesfile",
			ref:          "ghcr.io/falcosecurity/rules/default:1.0.0",
			digest:       "sha256:123456",
			want: filepath.Join("cache", "blobs", "rulesfile",
				"ghcr.io-falcosecurity-rules-default-1.0.0", "sha256-123456"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BlobPath(tt.cacheDir, tt.artifactType, tt.ref, tt.digest, tt.goos, tt.goarch)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRefToPath(t *testing.T) {
	tests := []struct {
		name string
		ref  string
		want string
	}{
		{
			name: "slashes and colon",
			ref:  "ghcr.io/falcosecurity/plugins/cloudtrail:0.12.0",
			want: "ghcr.io-falcosecurity-plugins-cloudtrail-0.12.0",
		},
		{
			name: "digest reference with at-sign",
			ref:  "ghcr.io/falcosecurity/plugins/json@sha256:abc123",
			want: "ghcr.io-falcosecurity-plugins-json-sha256-abc123",
		},
		{
			name: "no special characters is unchanged",
			ref:  "simplename",
			want: "simplename",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, RefToPath(tt.ref))
		})
	}
}

func TestFetchBlob(t *testing.T) {
	tests := []struct {
		name    string
		content []byte
		perm    fs.FileMode
		// setup prepares dir and returns the blobPath to store at.
		setup func(t *testing.T, dir string) string
		// wantErrContains, when set, means storing must fail with an error containing this text;
		// wantPermDecimal is checked instead when it's empty.
		wantErrContains string
		wantPermDecimal string
	}{
		{
			name:    "writes content and a decimal perm companion file",
			content: []byte("hello world"),
			perm:    0o750,
			setup: func(_ *testing.T, dir string) string {
				return filepath.Join(dir, "nested", "blob")
			},
			wantPermDecimal: "488", // 0o750
		},
		{
			name:    "overwrites an existing blob",
			content: []byte("v2"),
			perm:    0o600,
			setup: func(t *testing.T, dir string) string {
				blobPath := filepath.Join(dir, "blob")
				require.NoError(t, store(blobPath, []byte("v1"), 0o644))
				return blobPath
			},
			wantPermDecimal: "384", // 0o600
		},
		{
			name:    "error when the blob directory cannot be created",
			content: []byte("data"),
			perm:    0o644,
			setup: func(t *testing.T, dir string) string {
				// "blocker" exists as a regular file, so it can't be used as a directory component.
				blocker := filepath.Join(dir, "blocker")
				require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))
				return filepath.Join(blocker, "blob")
			},
			wantErrContains: "create blob file: mkdir ",
		},
		{
			name:    "error when the temp file cannot be created",
			content: []byte("data"),
			perm:    0o644,
			setup: func(t *testing.T, dir string) string {
				if os.Geteuid() == 0 {
					t.Skip("permission checks are bypassed when running as root")
				}
				require.NoError(t, os.Chmod(dir, 0o500)) // read+execute only: no new files allowed
				t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
				return filepath.Join(dir, "blob")
			},
			wantErrContains: "create blob file: open ",
		},
		{
			name:    "error when the rename target is a non-empty directory",
			content: []byte("data"),
			perm:    0o644,
			setup: func(t *testing.T, dir string) string {
				blobPath := filepath.Join(dir, "blob")
				require.NoError(t, os.Mkdir(blobPath, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(blobPath, "occupied"), []byte("x"), 0o600))
				return blobPath
			},
			wantErrContains: "put blob at",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			blobPath := tt.setup(t, dir)

			err := store(blobPath, tt.content, tt.perm)

			if tt.wantErrContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				assert.Empty(t, strayFiles(t, blobPath), "a failure leaves no file behind")
				return
			}
			require.NoError(t, err)

			content, err := os.ReadFile(blobPath)
			require.NoError(t, err)
			assert.Equal(t, string(tt.content), string(content))

			perm, err := os.ReadFile(blobPath + PermSuffix)
			require.NoError(t, err)
			assert.Equal(t, tt.wantPermDecimal, string(perm))
		})
	}
}

func TestFetchBlob_ConcurrentSamePath(t *testing.T) {
	dir := t.TempDir()
	blobPath := filepath.Join(dir, "blobs", "shared")
	cache := NewCache(dir)
	start := make(chan struct{})
	errs := make(chan error, 32)

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			<-start
			errs <- storeIn(cache, blobPath, []byte("shared content"), 0o750)
		})
	}
	close(start)
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	content, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	assert.Equal(t, []byte("shared content"), content)
	assert.Empty(t, strayFiles(t, blobPath))
}

// strayFiles returns the names of what is next to the blob at blobPath, other than the blob and the
// file that records its mode.
func strayFiles(t *testing.T, blobPath string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(blobPath))
	if err != nil {
		return nil // no directory, or what stands in for it: nothing was left there
	}
	var stray []string
	for _, entry := range entries {
		if name := entry.Name(); name != filepath.Base(blobPath) && name != filepath.Base(blobPath)+PermSuffix {
			stray = append(stray, name)
		}
	}
	return stray
}

func TestReadPerm(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, blobPath string)
		want  fs.FileMode
	}{
		{
			name: "reads a valid perm file",
			setup: func(t *testing.T, blobPath string) {
				require.NoError(t, store(blobPath, []byte("x"), 0o700))
			},
			want: 0o700,
		},
		{
			name: "missing perm file defaults to 0o755",
			setup: func(t *testing.T, blobPath string) {
				require.NoError(t, os.WriteFile(blobPath, []byte("x"), 0o600)) // no .perm companion
			},
			want: 0o755,
		},
		{
			name: "unparseable perm file defaults to 0o755",
			setup: func(t *testing.T, blobPath string) {
				require.NoError(t, os.WriteFile(blobPath+PermSuffix, []byte("not-a-number"), 0o600))
			},
			want: 0o755,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			blobPath := filepath.Join(dir, "blob")
			tt.setup(t, blobPath)
			assert.Equal(t, tt.want, ReadPerm(blobPath))
		})
	}
}

// The file of a fetch is remembered only for as long as the fetch lasts, whether or not it succeeds.
func TestFetchBlob_ForgetsItsFileWhenDone(t *testing.T) {
	cache := NewCache(t.TempDir())
	blobPath := BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	for _, fetchErr := range []error{nil, errors.New("pull failed")} {
		err := cache.fetchBlob(blobPath, 0o644, func(io.Writer) error {
			assert.Len(t, cache.fetching, 1)
			return fetchErr
		}, func() error { return nil })

		require.Equal(t, fetchErr, err)
		assert.Empty(t, cache.fetching)
	}
}
