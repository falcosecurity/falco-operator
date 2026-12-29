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

package artifactcache_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/types"

	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
	cachefake "github.com/falcosecurity/falco-operator/internal/pkg/artifactcache/fake"
	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

func TestCache_Load(t *testing.T) {
	tests := []struct {
		name            string
		setup           func(t *testing.T, dir string)
		wantErrContains string
		check           func(t *testing.T, dir string, c *artifactcache.Cache)
	}{
		{
			name: "cold start with no snapshot file succeeds with an empty index",
			check: func(t *testing.T, _ string, c *artifactcache.Cache) {
				t.Helper()
				_, ok := c.Lookup("Plugin", "ns", "json", "linux-amd64")
				assert.False(t, ok)
			},
		},
		{
			name: "creates the blobs directory if missing",
			check: func(t *testing.T, dir string, _ *artifactcache.Cache) {
				t.Helper()
				info, err := os.Stat(filepath.Join(dir, artifactcache.BlobsDir))
				require.NoError(t, err)
				assert.True(t, info.IsDir())
			},
		},
		{
			name: "corrupt snapshot file returns an error",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, "index.json"), []byte("not json"), 0o600))
			},
			wantErrContains: "parse snapshot",
		},
		{
			name: "snapshot file that is actually a directory fails to read (not a missing-file case)",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Mkdir(filepath.Join(dir, "index.json"), 0o755))
			},
			wantErrContains: "read snapshot",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.setup != nil {
				tt.setup(t, dir)
			}
			c := artifactcache.NewCache(dir)
			err := c.Load()

			if tt.wantErrContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				return
			}
			require.NoError(t, err)
			if tt.check != nil {
				tt.check(t, dir, c)
			}
		})
	}
}

// A snapshot written by an older build indexes entries under lowercase artifact types. They are loaded under the
// kind names used since, so their owners are still found and their blobs still counted.
func TestCache_Load_RenamesLegacyArtifactTypes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, artifactcache.BlobsDir), 0o750))
	legacy := `{"version":1,"entries":[
		{"artifactType":"plugin","namespace":"ns","name":"json","platformKey":"linux-amd64","blobPath":"blobs/p"},
		{"artifactType":"rulesfile","namespace":"ns","name":"rules","blobPath":"blobs/r"}]}`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.json"), []byte(legacy), 0o600))

	c := artifactcache.NewCache(dir)
	require.NoError(t, c.Load())

	assert.Equal(t, []types.NamespacedName{{Namespace: "ns", Name: "json"}}, c.Owners("Plugin"))
	assert.Equal(t, []types.NamespacedName{{Namespace: "ns", Name: "rules"}}, c.Owners("Rulesfile"))
	assert.Empty(t, c.Owners("plugin"))
	_, ok := c.Lookup("Plugin", "ns", "json", "linux-amd64")
	assert.True(t, ok)
}

func TestCache_Load_BlobsDirCannotBeCreated(t *testing.T) {
	base := t.TempDir()
	// cacheDir itself is a regular file, so MkdirAll(cacheDir/blobs) can't create anything
	// under it.
	cacheDir := filepath.Join(base, "not-a-dir")
	require.NoError(t, os.WriteFile(cacheDir, []byte("x"), 0o600))

	c := artifactcache.NewCache(cacheDir)
	err := c.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "create blobs dir")
}

func TestCache_Dir(t *testing.T) {
	dir := t.TempDir()
	c := artifactcache.NewCache(dir)
	assert.Equal(t, dir, c.Dir())
}

func TestCache_Load_RestartResilience(t *testing.T) {
	dir := t.TempDir()

	first := artifactcache.NewCache(dir)
	require.NoError(t, first.Load())
	blobPath := filepath.Join(dir, "blobs", "plugin", "ref", "sha256-abc-linux-amd64")
	require.NoError(t, cachefake.WriteBlob(blobPath, []byte("content"), 0o755))
	require.NoError(t, cachefake.Reference(first, "Plugin", "ns", "json", "linux-amd64", blobPath))

	second := artifactcache.NewCache(dir)
	require.NoError(t, second.Load())

	got, ok := second.Lookup("Plugin", "ns", "json", "linux-amd64")
	require.True(t, ok)
	assert.Equal(t, blobPath, got)
}

func TestCache_Owners(t *testing.T) {
	for _, tc := range []struct {
		name, kind, otherKind string
		platforms             []string
	}{
		{name: "plugin platform variants", kind: "Plugin", otherKind: "Rulesfile", platforms: []string{"linux-amd64", "linux-arm64"}},
		{name: "platform independent rulesfile", kind: "Rulesfile", otherKind: "Plugin", platforms: []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := artifactcache.NewCache(t.TempDir())
			require.NoError(t, c.Load())
			require.Empty(t, c.Owners(tc.kind))
			blob := filepath.Join(c.Dir(), "blobs", "shared")
			require.NoError(t, cachefake.WriteBlob(blob, []byte("content"), 0o644))
			for _, platform := range tc.platforms {
				require.NoError(t, cachefake.Reference(c, tc.kind, "ns", "one", platform, blob))
			}
			require.NoError(t, cachefake.Reference(c, tc.kind, "other-ns", "one", tc.platforms[0], blob))
			require.NoError(t, cachefake.Reference(c, tc.kind, "ns", "two", tc.platforms[0], blob))
			require.NoError(t, cachefake.Reference(c, tc.otherKind, "ns", "rules", "", blob))
			want := []types.NamespacedName{
				{Namespace: "ns", Name: "one"},
				{Namespace: "other-ns", Name: "one"},
				{Namespace: "ns", Name: "two"},
			}
			reloaded := artifactcache.NewCache(c.Dir())
			require.NoError(t, reloaded.Load())
			for _, cache := range []*artifactcache.Cache{c, reloaded} {
				owners := cache.Owners(tc.kind)
				require.ElementsMatch(t, want, owners, "platform variants must enqueue their CR only once")
				owners[0].Name = "changed"
				require.ElementsMatch(t, want, cache.Owners(tc.kind), "caller must not mutate the index")
				require.Equal(t, []types.NamespacedName{{Namespace: "ns", Name: "rules"}}, cache.Owners(tc.otherKind))
				require.Empty(t, cache.Owners("config"))
			}

			owners := c.Owners(tc.kind)
			require.NoError(t, c.RemoveAll(tc.kind, "ns", "one"))
			require.ElementsMatch(t, want, owners, "later mutations must not change the returned snapshot")
			assert.ElementsMatch(t, want[1:], c.Owners(tc.kind))

			var wg sync.WaitGroup
			for range 20 {
				wg.Add(2)
				go func() {
					defer wg.Done()
					assert.NoError(t, cachefake.Reference(c, tc.kind, "ns", "concurrent", tc.platforms[0], blob))
				}()
				go func() {
					defer wg.Done()
					c.Owners(tc.kind)
				}()
			}
			wg.Wait()
			require.NoError(t, c.RemoveAll(tc.kind, "ns", "concurrent"))
			assert.ElementsMatch(t, want[1:], c.Owners(tc.kind))
		})
	}
}

func TestCache_Lookup(t *testing.T) {
	dir := t.TempDir()
	c := artifactcache.NewCache(dir)
	require.NoError(t, c.Load())

	blobAmd64 := filepath.Join(dir, "blobs", "amd64")
	blobArm64 := filepath.Join(dir, "blobs", "arm64")
	require.NoError(t, cachefake.WriteBlob(blobAmd64, []byte("x"), 0o755))
	require.NoError(t, cachefake.WriteBlob(blobArm64, []byte("x"), 0o755))
	require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blobAmd64))
	require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-arm64", blobArm64))

	tests := []struct {
		name        string
		platformKey string
		wantBlob    string
		wantOK      bool
	}{
		{name: "amd64 hit", platformKey: "linux-amd64", wantBlob: blobAmd64, wantOK: true},
		{name: "arm64 hit, does not collide with amd64", platformKey: "linux-arm64", wantBlob: blobArm64, wantOK: true},
		{name: "miss on unknown platform key", platformKey: "linux-riscv64", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := c.Lookup("Plugin", "ns", "json", tt.platformKey)
			assert.Equal(t, tt.wantOK, ok)
			if tt.wantOK {
				assert.Equal(t, tt.wantBlob, got)
			}
		})
	}
}

func TestCache_ReferenceToBlobThatIsThere(t *testing.T) {
	t.Run("first write indexes the blob and evicts nothing", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		blobPath := filepath.Join(dir, "blobs", "v1")
		require.NoError(t, cachefake.WriteBlob(blobPath, []byte("x"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", blobPath))

		got, ok := c.Lookup("Rulesfile", "ns", "rules", "")
		require.True(t, ok)
		assert.Equal(t, blobPath, got)
		assert.True(t, c.BlobExists(blobPath))
	})

	t.Run("setting the same entry twice does not leak a reference", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		blobPath := filepath.Join(dir, "blobs", "v1")
		require.NoError(t, cachefake.WriteBlob(blobPath, []byte("x"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", blobPath))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", blobPath))
		require.NoError(t, c.RemoveAll("Rulesfile", "ns", "rules"))

		_, err := os.Stat(blobPath)
		assert.True(t, os.IsNotExist(err), "the blob must be removed with its only logical reference")
		assert.False(t, c.BlobExists(blobPath))
	})

	t.Run("overwrite evicts the old blob once nothing else references it (immediate eviction mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		oldBlob := filepath.Join(dir, "blobs", "v1")
		newBlob := filepath.Join(dir, "blobs", "v2")
		require.NoError(t, cachefake.WriteBlob(oldBlob, []byte("v1"), 0o755))
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("v2"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", oldBlob))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", newBlob))

		_, err := os.Stat(oldBlob)
		assert.True(t, os.IsNotExist(err), "old blob should have been removed")
		_, err = os.Stat(oldBlob + artifactcache.PermSuffix)
		assert.True(t, os.IsNotExist(err), "old blob's .perm companion should have been removed")
		assert.False(t, c.BlobExists(oldBlob))

		got, ok := c.Lookup("Rulesfile", "ns", "rules", "")
		require.True(t, ok)
		assert.Equal(t, newBlob, got)
	})

	t.Run("evicting the last blob under a ref also removes the now-empty ref directory (immediate eviction mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		oldBlob := artifactcache.BlobPath(dir, "Plugin", "old-ref", "sha256:old", "linux", "amd64")
		newBlob := artifactcache.BlobPath(dir, "Plugin", "new-ref", "sha256:new", "linux", "amd64")
		require.NoError(t, cachefake.WriteBlob(oldBlob, []byte("v1"), 0o755))
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("v2"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", oldBlob))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", newBlob))

		_, err := os.Stat(filepath.Dir(oldBlob))
		assert.True(t, os.IsNotExist(err), "old-ref's now-empty directory should have been removed")
		_, err = os.Stat(filepath.Dir(newBlob))
		assert.NoError(t, err, "new-ref's directory (still holding newBlob) must survive")
	})

	t.Run("ref directory survives eviction while a sibling blob remains in it", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		// Same ref, different digests: both blobs share one ref directory.
		blob1 := artifactcache.BlobPath(dir, "Plugin", "shared-ref", "sha256:aaa", "linux", "amd64")
		blob2 := artifactcache.BlobPath(dir, "Plugin", "shared-ref", "sha256:bbb", "linux", "amd64")
		require.NoError(t, cachefake.WriteBlob(blob1, []byte("v1"), 0o755))
		require.NoError(t, cachefake.WriteBlob(blob2, []byte("v2"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blob1))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blob2))

		_, err := os.Stat(filepath.Dir(blob1))
		assert.NoError(t, err, "shared ref directory must survive: blob2 still lives in it")
		_, err = os.Stat(blob2)
		assert.NoError(t, err, "sibling blob must be untouched")
	})

	t.Run("overwrite keeps the old blob while another CR still references it", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		sharedBlob := filepath.Join(dir, "blobs", "shared")
		newBlob := filepath.Join(dir, "blobs", "new")
		require.NoError(t, cachefake.WriteBlob(sharedBlob, []byte("x"), 0o755))
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("y"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "a", "", sharedBlob))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "b", "", sharedBlob))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "a", "", newBlob))

		_, err := os.Stat(sharedBlob)
		require.NoError(t, err, "shared blob must survive: CR b still references it")
		assert.True(t, c.BlobExists(sharedBlob))

		got, ok := c.Lookup("Plugin", "ns", "b", "")
		require.True(t, ok)
		assert.Equal(t, sharedBlob, got)
	})

	t.Run("old blob that can't be removed (non-empty directory) is logged and skipped (immediate eviction mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		oldBlob := filepath.Join(dir, "blobs", "old-dir")
		require.NoError(t, cachefake.WriteBlob(oldBlob, []byte("v1"), 0o755))
		newBlob := filepath.Join(dir, "blobs", "v2")
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("v2"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", oldBlob))

		// What is at the path of the old blob becomes a non-empty directory: os.Remove fails,
		// exercising derefLocked's best-effort logged-and-swallowed branch.
		require.NoError(t, os.Remove(oldBlob))
		require.NoError(t, os.MkdirAll(oldBlob, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(oldBlob, "occupied"), []byte("x"), 0o600))

		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", newBlob))

		_, err := os.Stat(oldBlob)
		require.NoError(t, err, "removal failure must not be fatal, and the directory stays behind")
		assert.False(t, c.BlobExists(oldBlob), "refcount is still dropped even though the physical removal failed")
	})

	t.Run("overwrite dereferences the old blob but leaves it on disk pending eviction (default mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir) // default: deferred eviction
		require.NoError(t, c.Load())

		oldBlob := filepath.Join(dir, "blobs", "v1")
		newBlob := filepath.Join(dir, "blobs", "v2")
		require.NoError(t, cachefake.WriteBlob(oldBlob, []byte("v1"), 0o755))
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("v2"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", oldBlob))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "rules", "", newBlob))

		_, err := os.Stat(oldBlob)
		assert.NoError(t, err, "old blob must still be on disk, pending eviction by Sweep")
		assert.True(t, c.BlobExists(oldBlob),
			"a lingering blob must still report as existing so EnsureBlob can reuse it without a registry re-pull")

		got, ok := c.Lookup("Rulesfile", "ns", "rules", "")
		require.True(t, ok)
		assert.Equal(t, newBlob, got)
	})

	t.Run("referenced again before eviction cancels the pending eviction (default mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir) // default: deferred eviction
		require.NoError(t, c.Load())

		blob := filepath.Join(dir, "blobs", "v1")
		other := filepath.Join(dir, "blobs", "v2")
		require.NoError(t, cachefake.WriteBlob(blob, []byte("v1"), 0o755))
		require.NoError(t, cachefake.WriteBlob(other, []byte("v2"), 0o755))

		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "a", "", blob))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "a", "", other)) // dereferences blob, pending eviction
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "b", "", blob))  // re-referenced by a different CR

		assert.True(t, c.BlobExists(blob))
		_, err := os.Stat(blob)
		assert.NoError(t, err)

		got, ok := c.Lookup("Rulesfile", "ns", "b", "")
		require.True(t, ok)
		assert.Equal(t, blob, got)
	})

	t.Run("a blob path that can't be made relative to cacheDir is persisted as-is", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		// A relative blobPath can't be expressed relative to the (absolute) cacheDir via
		// filepath.Rel, exercising persistIndexLocked's raw-fallback branch.
		t.Chdir(t.TempDir())
		require.NoError(t, cachefake.WriteBlob("relative/blob", []byte("x"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "", "relative/blob"))

		got, ok := c.Lookup("Plugin", "ns", "json", "")
		require.True(t, ok)
		assert.Equal(t, "relative/blob", got)
	})

	t.Run("snapshot write failure propagates", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permission checks are bypassed when running as root")
		}
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		blob := filepath.Join(t.TempDir(), "blob")
		require.NoError(t, cachefake.WriteBlob(blob, []byte("x"), 0o755))
		require.NoError(t, os.Chmod(dir, 0o500)) // read+execute only: no new files allowed
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

		err := cachefake.Reference(c, "Plugin", "ns", "json", "", blob)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write snapshot")
		_, ok := c.Lookup("Plugin", "ns", "json", "")
		assert.False(t, ok, "a failed snapshot write must not change the live index")
		assert.False(t, c.BlobExists(blob))
	})

	t.Run("snapshot rename failure propagates", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		// index.json is occupied by a directory, so the tmp-file rename can't land.
		require.NoError(t, os.Mkdir(filepath.Join(dir, "index.json"), 0o755))
		blob := filepath.Join(t.TempDir(), "blob")
		require.NoError(t, cachefake.WriteBlob(blob, []byte("x"), 0o755))

		err := cachefake.Reference(c, "Plugin", "ns", "json", "", blob)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rename snapshot")
		_, ok := c.Lookup("Plugin", "ns", "json", "")
		assert.False(t, ok, "a failed snapshot rename must not change the live index")
		assert.False(t, c.BlobExists(blob))
	})

	t.Run("failed overwrite preserves the previous entry and blob", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		oldBlob := filepath.Join(dir, "blobs", "old")
		newBlob := filepath.Join(dir, "blobs", "new")
		require.NoError(t, cachefake.WriteBlob(oldBlob, []byte("old"), 0o755))
		require.NoError(t, cachefake.WriteBlob(newBlob, []byte("new"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "", oldBlob))

		snapshotPath := filepath.Join(dir, "index.json")
		backupPath := snapshotPath + ".backup"
		require.NoError(t, os.Rename(snapshotPath, backupPath))
		require.NoError(t, os.Mkdir(snapshotPath, 0o755))

		err := cachefake.Reference(c, "Plugin", "ns", "json", "", newBlob)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rename snapshot")

		got, ok := c.Lookup("Plugin", "ns", "json", "")
		require.True(t, ok)
		assert.Equal(t, oldBlob, got)
		assert.FileExists(t, oldBlob, "the old blob must not be evicted before the snapshot commits")
		assert.True(t, c.BlobExists(oldBlob))
		assert.False(t, c.BlobExists(newBlob))

		require.NoError(t, os.Remove(snapshotPath))
		require.NoError(t, os.Rename(backupPath, snapshotPath))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "", newBlob))
		_, err = os.Stat(oldBlob)
		assert.True(t, os.IsNotExist(err), "a successful retry must evict the old blob")
	})

	t.Run("-race: concurrent Lookup and Reference", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		var wg sync.WaitGroup
		for range 20 {
			wg.Add(2)
			go func() {
				defer wg.Done()
				blobPath := filepath.Join(dir, "blobs", "concurrent")
				_ = cachefake.WriteBlob(blobPath, []byte("x"), 0o755)
				_ = cachefake.Reference(c, "Plugin", "ns", "concurrent", "", blobPath)
			}()
			go func() {
				defer wg.Done()
				c.Lookup("Plugin", "ns", "concurrent", "")
			}()
		}
		wg.Wait()
	})
}

func TestCache_RemoveAll(t *testing.T) {
	t.Run("removes every platform variant and evicts unreferenced blobs, leaves other CRs alone (immediate eviction mode)", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		blobAmd64 := filepath.Join(dir, "blobs", "amd64")
		blobArm64 := filepath.Join(dir, "blobs", "arm64")
		otherBlob := filepath.Join(dir, "blobs", "other")
		require.NoError(t, cachefake.WriteBlob(blobAmd64, []byte("x"), 0o755))
		require.NoError(t, cachefake.WriteBlob(blobArm64, []byte("x"), 0o755))
		require.NoError(t, cachefake.WriteBlob(otherBlob, []byte("x"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blobAmd64))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-arm64", blobArm64))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "other-name", "", otherBlob))

		require.NoError(t, c.RemoveAll("Plugin", "ns", "json"))

		_, ok := c.Lookup("Plugin", "ns", "json", "linux-amd64")
		assert.False(t, ok)
		_, ok = c.Lookup("Plugin", "ns", "json", "linux-arm64")
		assert.False(t, ok)
		_, err := os.Stat(blobAmd64)
		assert.True(t, os.IsNotExist(err))
		_, err = os.Stat(blobArm64)
		assert.True(t, os.IsNotExist(err))

		got, ok := c.Lookup("Plugin", "ns", "other-name", "")
		require.True(t, ok, "unrelated CR's entry must survive RemoveAll for a different name")
		assert.Equal(t, otherBlob, got)
		_, err = os.Stat(otherBlob)
		assert.NoError(t, err)
	})

	t.Run("no-op when nothing is indexed for the CR", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir)
		require.NoError(t, c.Load())

		require.NoError(t, c.RemoveAll("Plugin", "ns", "missing"))

		// A populated index must not be cloned just to discover that this CR is absent.
		blobPath := filepath.Join(dir, "blobs", "other")
		require.NoError(t, cachefake.WriteBlob(blobPath, []byte("other"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "other", "linux-amd64", blobPath))
		require.NoError(t, cachefake.Reference(c, "Plugin", "other-ns", "missing", "linux-arm64", blobPath))
		require.NoError(t, cachefake.Reference(c, "Rulesfile", "ns", "missing", "", blobPath))
		snapshotPath := filepath.Join(dir, "index.json")
		before, err := os.ReadFile(snapshotPath)
		require.NoError(t, err)

		allocs := testing.AllocsPerRun(100, func() {
			if err := c.RemoveAll("Plugin", "ns", "missing"); err != nil {
				t.Fatal(err)
			}
		})
		assert.Zero(t, allocs, "a no-op removal must not allocate an index snapshot")
		after, err := os.ReadFile(snapshotPath)
		require.NoError(t, err)
		assert.Equal(t, before, after)
		assert.True(t, c.BlobExists(blobPath))
	})

	t.Run("-race: concurrent removals and updates preserve shared blob references", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())
		blobPath := filepath.Join(dir, "blobs", "shared")
		require.NoError(t, cachefake.WriteBlob(blobPath, []byte("Plugin"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "other", "linux-amd64", blobPath))

		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				assert.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blobPath))
				assert.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-arm64", blobPath))
			})
			wg.Go(func() {
				assert.NoError(t, c.RemoveAll("Plugin", "ns", "json"))
				c.Lookup("Plugin", "ns", "json", "linux-amd64")
			})
		}
		wg.Wait()
		require.NoError(t, c.RemoveAll("Plugin", "ns", "json"))
		assert.FileExists(t, blobPath, "another CR still references the shared blob")

		restarted := artifactcache.NewCache(dir)
		require.NoError(t, restarted.Load())
		for _, platform := range []string{"linux-amd64", "linux-arm64"} {
			_, ok := restarted.Lookup("Plugin", "ns", "json", platform)
			assert.False(t, ok)
		}
		got, ok := restarted.Lookup("Plugin", "ns", "other", "linux-amd64")
		require.True(t, ok)
		assert.Equal(t, blobPath, got)
		require.NoError(t, c.RemoveAll("Plugin", "ns", "other"))
		assert.NoFileExists(t, blobPath, "the last removal must release all references")
	})

	t.Run("failed removal changes neither the live index nor the persisted snapshot", func(t *testing.T) {
		dir := t.TempDir()
		c := artifactcache.NewCache(dir, artifactcache.WithEvictionGracePeriod(0))
		require.NoError(t, c.Load())

		blobPath := filepath.Join(dir, "blobs", "json")
		require.NoError(t, cachefake.WriteBlob(blobPath, []byte("Plugin"), 0o755))
		require.NoError(t, cachefake.Reference(c, "Plugin", "ns", "json", "linux-amd64", blobPath))

		snapshotPath := filepath.Join(dir, "index.json")
		backupPath := snapshotPath + ".backup"
		require.NoError(t, os.Rename(snapshotPath, backupPath))
		require.NoError(t, os.Mkdir(snapshotPath, 0o755))

		err := c.RemoveAll("Plugin", "ns", "json")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rename snapshot")
		got, ok := c.Lookup("Plugin", "ns", "json", "linux-amd64")
		require.True(t, ok)
		assert.Equal(t, blobPath, got)
		assert.FileExists(t, blobPath, "the blob must not be evicted before the snapshot commits")

		require.NoError(t, os.Remove(snapshotPath))
		require.NoError(t, os.Rename(backupPath, snapshotPath))
		require.NoError(t, c.RemoveAll("Plugin", "ns", "json"))

		restarted := artifactcache.NewCache(dir)
		require.NoError(t, restarted.Load())
		_, ok = restarted.Lookup("Plugin", "ns", "json", "linux-amd64")
		assert.False(t, ok, "a successful retry must remain removed after restart")
		_, err = os.Stat(blobPath)
		assert.True(t, os.IsNotExist(err))
	})
}

func TestCache_LookupDigest(t *testing.T) {
	oldDigest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newDigest := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	for _, tc := range []struct{ artifactType, goos, goarch, platform string }{
		{"Plugin", "linux", "amd64", "linux-amd64"},
		{"Plugin", "linux", "arm64", "linux-arm64"},
		{"Rulesfile", "", "", ""},
	} {
		t.Run(tc.artifactType+"/"+tc.platform, func(t *testing.T) {
			cache := artifactcache.NewCache(t.TempDir())
			require.NoError(t, cache.Load())
			oldPath := artifactcache.BlobPath(cache.Dir(), tc.artifactType, "repo:old", oldDigest, tc.goos, tc.goarch)
			newPath := artifactcache.BlobPath(cache.Dir(), tc.artifactType, "repo:new", newDigest, tc.goos, tc.goarch)
			require.NoError(t, cachefake.WriteBlob(oldPath, []byte("old"), 0o644))
			require.NoError(t, cachefake.WriteBlob(newPath, []byte("new"), 0o644))
			require.NoError(t, cachefake.Reference(cache, tc.artifactType, "ns", "name", tc.platform, oldPath))

			// Existing snapshots already encode digest and platform in the immutable blob path.
			reloaded := artifactcache.NewCache(cache.Dir())
			require.NoError(t, reloaded.Load())
			selected, ok := reloaded.LookupDigest(tc.artifactType, "ns", "name", tc.platform, oldDigest)
			require.True(t, ok)
			require.Equal(t, oldPath, selected)
			for _, requested := range []string{"", newDigest} {
				path, found := reloaded.LookupDigest(tc.artifactType, "ns", "name", tc.platform, requested)
				require.False(t, found)
				require.Empty(t, path)
			}
			_, ok = reloaded.LookupDigest(tc.artifactType, "other-ns", "name", tc.platform, oldDigest)
			require.False(t, ok)
			_, ok = reloaded.LookupDigest(tc.artifactType, "ns", "other-name", tc.platform, oldDigest)
			require.False(t, ok)
			_, ok = reloaded.LookupDigest(tc.artifactType, "ns", "name", "other-platform", oldDigest)
			require.False(t, ok)

			require.NoError(t, cachefake.Reference(reloaded, tc.artifactType, "ns", "name", tc.platform, newPath))
			// A lookup made before the index update still identifies the old bytes, not the new slot.
			content, err := os.ReadFile(selected)
			require.NoError(t, err)
			require.Equal(t, []byte("old"), content)
			_, ok = reloaded.LookupDigest(tc.artifactType, "ns", "name", tc.platform, oldDigest)
			require.False(t, ok)
			current, ok := reloaded.LookupDigest(tc.artifactType, "ns", "name", tc.platform, newDigest)
			require.True(t, ok)
			require.Equal(t, newPath, current)
		})
	}
}

func TestCache_Ensure(t *testing.T) {
	const missingFile = "missing file"
	for _, state := range []string{"referenced", "pending eviction", "orphan", missingFile} {
		t.Run(state, func(t *testing.T) {
			cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(time.Nanosecond))
			require.NoError(t, cache.Load())
			path := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64")
			require.NoError(t, cachefake.WriteBlob(path, []byte("existing"), 0o755))
			old := time.Now().Add(-time.Hour)
			require.NoError(t, os.Chtimes(path, old, old))
			if state != "orphan" {
				require.NoError(t, cachefake.Reference(cache, "Plugin", "ns", "old", "linux-arm64", path))
			}
			if state == "pending eviction" {
				require.NoError(t, cache.RemoveAll("Plugin", "ns", "old"))
			}
			if state == missingFile {
				require.NoError(t, os.Remove(path))
			}
			calls := 0
			err := cache.Ensure("Plugin", "ns", "new", "linux-arm64", path, 0o755, func(dst io.Writer) error {
				calls++
				// A fetch can call back into the cache: it runs outside its mutex.
				_, sweepErr := cache.Sweep(context.Background())
				require.NoError(t, sweepErr)
				_, err := io.WriteString(dst, "downloaded")
				return err
			})
			require.NoError(t, err)
			if state == missingFile {
				require.Equal(t, 1, calls)
				content, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, "downloaded", string(content))
			} else {
				require.Zero(t, calls)
			}
			indexed, ok := cache.Lookup("Plugin", "ns", "new", "linux-arm64")
			require.True(t, ok)
			require.Equal(t, path, indexed)
			removed, err := cache.Sweep(t.Context())
			require.NoError(t, err)
			require.Zero(t, removed)
			require.FileExists(t, path)
		})
	}
}

func TestCache_EnsureFailureKeepsPreviousReference(t *testing.T) {
	for _, failure := range []string{"fetch", "persist"} {
		t.Run(failure, func(t *testing.T) {
			cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(0))
			require.NoError(t, cache.Load())
			oldPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:old", "", "")
			newPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:new", "", "")
			require.NoError(t, cachefake.WriteBlob(oldPath, []byte("old"), 0o755))
			require.NoError(t, cachefake.Reference(cache, "Plugin", "ns", "Plugin", "", oldPath))
			if failure == "persist" {
				require.NoError(t, os.Mkdir(filepath.Join(cache.Dir(), "index.json.tmp"), 0o750))
			}
			err := cache.Ensure("Plugin", "ns", "Plugin", "", newPath, 0o755, func(dst io.Writer) error {
				if failure == "fetch" {
					return errors.New("fetch failed")
				}
				_, err := io.WriteString(dst, "new")
				return err
			})
			require.ErrorContains(t, err, map[string]string{"fetch": "fetch failed", "persist": "write snapshot"}[failure])
			indexed, ok := cache.Lookup("Plugin", "ns", "Plugin", "")
			require.True(t, ok)
			require.Equal(t, oldPath, indexed)
			require.FileExists(t, oldPath)
			restarted := artifactcache.NewCache(cache.Dir())
			require.NoError(t, restarted.Load())
			indexed, ok = restarted.Lookup("Plugin", "ns", "Plugin", "")
			require.True(t, ok)
			require.Equal(t, oldPath, indexed, "failed persistence must not publish a partial index")
		})
	}
}

// A sweep that evicts the previous blob while the new one is fetched into the same directory leaves
// the new one alone.
func TestCache_EnsureSurvivesSweepDuringFetch(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(time.Nanosecond))
	require.NoError(t, cache.Load())
	oldPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:old", "linux", "arm64")
	newPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:new", "linux", "arm64")
	require.NoError(t, cachefake.WriteBlob(oldPath, []byte("old"), 0o755))
	require.NoError(t, cachefake.Reference(cache, "Plugin", "ns", "plugin", "linux-arm64", oldPath))
	require.NoError(t, cache.RemoveAll("Plugin", "ns", "plugin"))

	err := cache.Ensure("Plugin", "ns", "plugin", "linux-arm64", newPath, 0o755, func(dst io.Writer) error {
		removed, sweepErr := cache.Sweep(t.Context())
		require.NoError(t, sweepErr)
		require.Equal(t, 1, removed)
		_, err := io.WriteString(dst, "new")
		return err
	})

	require.NoError(t, err)
	require.NoFileExists(t, oldPath)
	content, err := os.ReadFile(newPath)
	require.NoError(t, err)
	assert.Equal(t, "new", string(content))
}

// The file a blob is extracted into is left behind when the process stops before it is published.
func TestCache_SweepRemovesAbandonedTemporaryFile(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	dir := filepath.Dir(artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64"))
	require.NoError(t, os.MkdirAll(dir, 0o750))
	abandoned, recent := filepath.Join(dir, ".blob.tmp-1"), filepath.Join(dir, ".blob.tmp-2")
	require.NoError(t, os.WriteFile(abandoned, []byte("half a plugin"), 0o600))
	require.NoError(t, os.WriteFile(recent, []byte("half a plugin"), 0o600))
	old := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(abandoned, old, old))

	removed, err := cache.Sweep(t.Context())

	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	assert.NoFileExists(t, abandoned)
	assert.FileExists(t, recent)
}

// A blob that cannot be put in place is not in the cache: no reference to it is recorded, and the
// file it was fetched into is not left behind.
func TestCache_EnsureFailsWhenBlobCannotBePutInPlace(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64")

	err := cache.Ensure("Plugin", "ns", "plugin", "linux-arm64", blobPath, 0o755, func(io.Writer) error {
		// A directory that is not empty cannot be replaced by a file.
		return os.MkdirAll(filepath.Join(blobPath, "in the way"), 0o750)
	})

	require.ErrorContains(t, err, "put blob at")
	_, ok := cache.Lookup("Plugin", "ns", "plugin", "linux-arm64")
	assert.False(t, ok)
	left, err := os.ReadDir(filepath.Dir(blobPath))
	require.NoError(t, err)
	assert.Len(t, left, 1, "only what is in the way")
}

// A directory that has gone is nothing to sweep, but one that cannot be read is a sweep that did not
// look at everything.
func TestCache_SweepFailsOnDirectoryItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission checks are bypassed when running as root")
	}
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	dir := filepath.Dir(artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64"))
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.Chmod(dir, 0o000))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := cache.Sweep(t.Context())

	require.ErrorContains(t, err, "walk blobs dir")
}

// A blob that is there but cannot be read is an error, not a reason to fetch it again.
func TestCache_ContentFailsOnBlobItCannotRead(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	require.NoError(t, os.MkdirAll(blobPath, 0o750))

	content, err := cache.Content(blobPath, 0o644, func(io.Writer) error {
		t.Error("fetched a blob that is there")
		return nil
	})

	require.ErrorIs(t, err, syscall.EISDIR)
	assert.Empty(t, content)
}

func TestCache_Content(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	cached := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	missing := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:def", "", "")
	require.NoError(t, cachefake.WriteBlob(cached, []byte("cached"), 0o644))

	content, err := cache.Content(cached, 0o644, func(io.Writer) error {
		t.Error("fetched a blob that is cached")
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, "cached", string(content))

	content, err = cache.Content(missing, 0o644, func(dst io.Writer) error {
		_, err := io.WriteString(dst, "fetched")
		return err
	})
	require.NoError(t, err)
	assert.Equal(t, "fetched", string(content))
	assert.FileExists(t, missing)
	assert.False(t, cache.BlobExists(missing), "Content records no reference")
	assert.Equal(t, os.FileMode(0o644), artifactcache.ReadPerm(missing))
}

// Blobs ensured at the same time are all indexed.
func TestCache_EnsureConcurrently(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			name := fmt.Sprintf("plugin-%d", i)
			path := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/"+name, "sha256:abc", "linux", "amd64")
			assert.NoError(t, cache.Ensure("Plugin", "ns", name, "linux-amd64", path, 0o755, func(dst io.Writer) error {
				_, err := io.WriteString(dst, name)
				return err
			}))
		})
	}
	wg.Wait()
	for i := range 16 {
		_, ok := cache.Lookup("Plugin", "ns", fmt.Sprintf("plugin-%d", i), "linux-amd64")
		assert.True(t, ok)
	}
}

// The error of a blob that cannot be written is reported in a status, and a status that changes
// starts a new attempt at once. It must read the same at every attempt, though each writes a file
// with a name of its own.
func TestCache_WriteFailureReadsTheSameEveryTime(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	write := func(dst io.Writer) error {
		_, err := io.WriteString(dst, "rules")
		return err
	}
	attempt := func(blobPath string) string {
		_, err := cache.Content(blobPath, 0o644, write)
		require.Error(t, err)
		return err.Error()
	}

	t.Run("file cannot be created", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes to any directory")
		}
		blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/readonly", "sha256:abc", "", "")
		require.NoError(t, os.MkdirAll(filepath.Dir(blobPath), 0o750))
		// Not empty, so that it stays there after an attempt that failed.
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(blobPath), "another blob"), nil, 0o600))
		require.NoError(t, os.Chmod(filepath.Dir(blobPath), 0o500))
		t.Cleanup(func() { _ = os.Chmod(filepath.Dir(blobPath), 0o700) })

		first := attempt(blobPath)
		assert.Contains(t, first, "permission denied")
		assert.Equal(t, first, attempt(blobPath))
	})
	t.Run("file cannot be put in place", func(t *testing.T) {
		blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/taken", "sha256:abc", "", "")
		put := func() string {
			_, err := cache.Content(blobPath, 0o644, func(dst io.Writer) error {
				// Something takes the place of the blob while it is fetched.
				require.NoError(t, os.MkdirAll(filepath.Join(blobPath, "in the way"), 0o750))
				return write(dst)
			})
			require.NoError(t, os.RemoveAll(blobPath))
			require.Error(t, err)
			return err.Error()
		}

		first := put()
		assert.Contains(t, first, "put blob at "+blobPath)
		assert.Equal(t, first, put())
	})
}

// A file that cannot be closed was not written in full: it does not become a blob.
func TestCache_EnsureFailsWhenBlobFileCannotBeClosed(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64")

	err := cache.Ensure("Plugin", "ns", "plugin", "linux-arm64", blobPath, 0o755, func(dst io.Writer) error {
		_, _ = io.WriteString(dst, "half")
		return dst.(io.Closer).Close() // closing it again is what fails
	})

	require.ErrorContains(t, err, "close blob: close ")
	require.NoFileExists(t, blobPath)
	require.NoDirExists(t, filepath.Dir(blobPath))
	_, ok := cache.Lookup("Plugin", "ns", "plugin", "linux-arm64")
	assert.False(t, ok)
}

// The mode of the artifact is recorded next to the blob. The blob itself is for the operator only.
func TestCache_BlobFileIsPrivate(t *testing.T) {
	testio.Umask(t, 0o022)
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64")

	require.NoError(t, cache.Ensure("Plugin", "ns", "plugin", "linux-arm64", blobPath, 0o755, func(dst io.Writer) error {
		_, err := io.WriteString(dst, "x")
		return err
	}))

	info, err := os.Stat(blobPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Equal(t, os.FileMode(0o755), artifactcache.ReadPerm(blobPath))
	info, err = os.Stat(filepath.Dir(blobPath))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm())
}

// A fetch that fails removes the directory of its blob when nothing is left in it, and must not do
// so between the moment another fetch creates that directory and the moment it creates its file there.
// The two have to interleave for a regression to show, so a run that passes proves little; many
// iterations make a failure likely, and it needs more than one CPU.
func TestCache_FailedFetchKeepsDirectoryOfAnotherFetch(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	var wg sync.WaitGroup
	for _, fails := range []bool{true, false} {
		wg.Go(func() {
			for i := range 5000 {
				path := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", fmt.Sprintf("sha256:%t-%d", fails, i), "", "")
				_, err := cache.Content(path, 0o644, func(dst io.Writer) error {
					if fails {
						return errors.New("pull failed")
					}
					_, err := io.WriteString(dst, "x")
					return err
				})
				if fails {
					assert.EqualError(t, err, "pull failed")
					continue
				}
				if !assert.NoError(t, err) {
					return
				}
				_ = os.Remove(path)
				_ = os.Remove(path + artifactcache.PermSuffix)
			}
		})
	}
	wg.Wait()
}

// A fetch can take longer than a sweep waits before it removes a file nothing refers to. The file a
// blob is being fetched into is not such a file.
func TestCache_SweepKeepsFileOfFetchInProgress(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")

	err := cache.Ensure("Rulesfile", "ns", "rules", "", blobPath, 0o644, func(dst io.Writer) error {
		entries, err := os.ReadDir(filepath.Dir(blobPath))
		require.NoError(t, err)
		require.Len(t, entries, 1)
		long := time.Now().Add(-time.Hour)
		require.NoError(t, os.Chtimes(filepath.Join(filepath.Dir(blobPath), entries[0].Name()), long, long))
		removed, err := cache.Sweep(t.Context())
		require.NoError(t, err)
		assert.Zero(t, removed)
		_, err = io.WriteString(dst, "rules")
		return err
	})

	require.NoError(t, err)
	content, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	assert.Equal(t, "rules", string(content))
}

// sweepWhile sweeps the cache again and again until the function it returns is called.
func sweepWhile(t *testing.T, cache *artifactcache.Cache) (stop func()) {
	t.Helper()
	stopped, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stopped:
				return
			default:
				_, _ = cache.Sweep(t.Context())
			}
		}
	}()
	return func() {
		close(stopped)
		<-done
	}
}

// A blob whose eviction is due is removed by a sweep at any moment. Content returns what it fetched
// all the same: the sweep cannot come between putting the blob in place and opening it.
// A sweep has to land in that gap for a regression to show, so a run that passes proves little; many
// iterations make a failure likely.
func TestCache_ContentSurvivesEvictionOfItsBlob(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(time.Nanosecond))
	require.NoError(t, cache.Load())
	write := func(dst io.Writer) error {
		_, err := io.WriteString(dst, "rules")
		return err
	}
	defer sweepWhile(t, cache)()
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	for range 3000 {
		// The blob is referenced, then dereferenced and gone: its eviction is pending.
		require.NoError(t, cache.Ensure("Rulesfile", "ns", "rules", "", blobPath, 0o644, write))
		require.NoError(t, cache.RemoveAll("Rulesfile", "ns", "rules"))
		_ = os.Remove(blobPath)
		content, err := cache.Content(blobPath, 0o644, write)
		if !assert.NoError(t, err) {
			break
		}
		assert.Equal(t, "rules", string(content))
		_ = os.Remove(blobPath)
	}
}

// A blob Ensure has just put in place is there when Ensure returns: the sweep cannot come between
// putting it in place and recording the reference that cancels its eviction.
func TestCache_EnsureSurvivesEvictionOfItsBlob(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(time.Nanosecond))
	require.NoError(t, cache.Load())
	defer sweepWhile(t, cache)()
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	for range 3000 {
		require.NoError(t, cache.Ensure("Rulesfile", "ns", "rules", "", blobPath, 0o644, func(dst io.Writer) error {
			_, err := io.WriteString(dst, "rules")
			return err
		}))
		if !assert.FileExists(t, blobPath) {
			break
		}
		// Dereferenced and gone: its eviction is pending when it is ensured again.
		require.NoError(t, cache.RemoveAll("Rulesfile", "ns", "rules"))
		_ = os.Remove(blobPath)
	}
}

// What failed is the fetch, whatever closing its file makes of it afterwards.
func TestCache_EnsureReportsFetchErrorBeforeCloseError(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Plugin", "test/plugin", "sha256:abc", "linux", "arm64")

	err := cache.Ensure("Plugin", "ns", "plugin", "linux-arm64", blobPath, 0o755, func(dst io.Writer) error {
		_ = dst.(io.Closer).Close() // closing it again is what fails
		return errors.New("pull failed")
	})

	require.EqualError(t, err, "pull failed")
}

// A blob that cannot be put in place leaves no directory behind for it.
func TestCache_FailureToPutBlobInPlaceLeavesNoDirectory(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	dir := filepath.Dir(blobPath)

	_, err := cache.Content(blobPath, 0o644, func(io.Writer) error {
		// The file being fetched into goes missing, so it cannot be put in place.
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		return os.Remove(filepath.Join(dir, entries[0].Name()))
	})

	require.ErrorContains(t, err, "put blob at "+blobPath)
	assert.NoDirExists(t, dir)
}

// A blob that is already there is referenced under the lock of the cache: owners that acquire it at
// the same time, while the cache is swept, are all indexed. Meaningful with -race.
func TestCache_EnsureExistingBlobConcurrently(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	require.NoError(t, cachefake.WriteBlob(blobPath, []byte("rules"), 0o644))
	defer sweepWhile(t, cache)()

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			assert.NoError(t, cache.Ensure("Rulesfile", "ns", fmt.Sprintf("rules-%d", i), "", blobPath, 0o644, func(io.Writer) error {
				t.Error("fetched a blob that is there")
				return nil
			}))
		})
	}
	wg.Wait()

	for i := range 16 {
		got, ok := cache.Lookup("Rulesfile", "ns", fmt.Sprintf("rules-%d", i), "")
		assert.True(t, ok)
		assert.Equal(t, blobPath, got)
	}
	assert.FileExists(t, blobPath)
}

// What is at the path of a blob and is not a file is not served as one, nor fetched over.
func TestCache_EnsureRefusesBlobThatIsNotAFile(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	require.NoError(t, os.MkdirAll(blobPath, 0o750))

	err := cache.Ensure("Rulesfile", "ns", "rules", "", blobPath, 0o644, func(io.Writer) error {
		t.Error("fetched over what is there")
		return nil
	})

	require.ErrorContains(t, err, "is not a regular file")
	_, ok := cache.Lookup("Rulesfile", "ns", "rules", "")
	assert.False(t, ok)
}

// A blob whose file cannot be created leaves no empty directory behind for it.
func TestCache_FailureToCreateBlobFileLeavesNoDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to any directory")
	}
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	blobPath := artifactcache.BlobPath(cache.Dir(), "Rulesfile", "test/rules", "sha256:abc", "", "")
	dir := filepath.Dir(blobPath)
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	_, err := cache.Content(blobPath, 0o644, func(io.Writer) error { return nil })

	require.ErrorContains(t, err, "create blob file: ")
	assert.NoDirExists(t, dir)
}
