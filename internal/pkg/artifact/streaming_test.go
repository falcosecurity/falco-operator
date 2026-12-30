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

package artifact

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"oras.land/oras-go/v2/registry/remote/auth"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
	fsfake "github.com/falcosecurity/falco-operator/internal/pkg/filesystem/fake"
	"github.com/falcosecurity/falco-operator/internal/pkg/oci/puller"
	pullerfake "github.com/falcosecurity/falco-operator/internal/pkg/oci/puller/fake"
	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

const (
	largeArtifactSize = 32 << 20
	// maxStreamingAlloc is far below the size of the artifact, and far above what its handling needs.
	maxStreamingAlloc = largeArtifactSize / 8
)

// assertLeavesNoFileOpen fails when f leaves a file descriptor open. It counts those of the whole
// process, so a test that uses it must not run in parallel. It is skipped where there is no
// /proc/self/fd to count them with.
func assertLeavesNoFileOpen(t *testing.T, f func()) {
	t.Helper()
	before, err := os.ReadDir("/proc/self/fd")
	f()
	if err != nil {
		t.Log("no /proc/self/fd to count the open files with")
		return
	}
	after, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	assert.LessOrEqual(t, len(after), len(before), "a file is left open")
}

func newDiskStore(t *testing.T) *LocalStore {
	t.Helper()
	testio.Umask(t, 0o022)
	root := t.TempDir()
	return &LocalStore{FS: filesystem.NewOSFileSystem(), Dirs: ArtifactDirs{
		Plugin: filepath.Join(root, "plugins"), Rulesfile: filepath.Join(root, "rules"), Config: filepath.Join(root, "config"),
	}}
}

func TestFetcher_FetchOCI_DoesNotHoldArtifactInMemory(t *testing.T) {
	content := bytes.Repeat([]byte("falco"), largeArtifactSize/5)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(ArtifactDigestHeader, testFetchDigest)
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	store := newDiskStore(t)
	fetcher := &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client(), FS: store.FS, Dirs: store.Dirs}
	var file *File

	allocated := testio.AllocatedBy(func() {
		result, err := fetcher.FetchOCI(t.Context(), "ns", "large", KindPlugin, testFetchDigest)
		require.NoError(t, err)
		defer result.Discard()
		_, file, err = store.Store(t.Context(), nil, "large", 50, KindPlugin, MediumOCI, result)
		require.NoError(t, err)
		intact, err := store.Verify(t.Context(), file)
		require.NoError(t, err)
		require.True(t, intact)
	})

	assert.Less(t, allocated, uint64(maxStreamingAlloc))
	require.FileExists(t, file.Path, "discarding a stored file must not remove it")
	assert.Empty(t, stagedFiles(t, file.Path))
	info, err := os.Stat(file.Path)
	require.NoError(t, err)
	assert.EqualValues(t, len(content), info.Size())
	assert.Equal(t, mustPermFor(t, KindPlugin), info.Mode().Perm())
}

// download writes what fetch writes to a staged file of store, as a fetcher does a download.
func download(store *LocalStore, kind Kind, fetch func(dst io.Writer) (string, error)) (FetchResult, error) {
	return stageDownload(store.FS, store.Dirs, kind, fetch)
}

// scanAll scans the artifacts of every kind on store, as a start does.
func scanAll(t *testing.T, store *LocalStore) {
	t.Helper()
	kinds := Kinds()
	for i := range kinds {
		_, _ = store.ScanAll(t.Context(), kinds[i].Kind)
	}
}

// stage stages content as a download of an artifact of kind does.
func stage(t *testing.T, store *LocalStore, kind Kind, content string) FetchResult {
	t.Helper()
	result, err := download(store, kind, func(dst io.Writer) (string, error) {
		_, err := io.WriteString(dst, content)
		return sha256hex([]byte(content)), err
	})
	require.NoError(t, err)
	return result
}

// storeStaged installs content as a download does: downloaded to a file, stored, discarded. It installs a rulesfile,
// whose filename carries its priority.
func storeStaged(t *testing.T, store *LocalStore, name string, current *File, priority int32, content string) (StoreAction, *File) {
	t.Helper()
	result := stage(t, store, KindRulesfile, content)
	defer func() {
		result.Discard()
		require.NoFileExists(t, result.StagedPath)
	}()
	action, file, err := store.Store(t.Context(), current, name, priority, KindRulesfile, MediumOCI, result)
	require.NoError(t, err)
	return action, file
}

func TestLocalStore_StoreStagedOverInstalledFile(t *testing.T) {
	for _, tc := range []struct {
		name     string
		priority int32
		content  string
		want     StoreAction
	}{
		{name: "new content", priority: 50, content: "v2", want: StoreActionUpdated},
		{name: "new priority", priority: 60, content: "v1", want: StoreActionPriorityChanged},
		{name: "new content and priority", priority: 60, content: "v2", want: StoreActionUpdated},
		{name: "nothing new", priority: 50, content: "v1", want: StoreActionUnchanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newDiskStore(t)
			action, installed := storeStaged(t, store, "rules", nil, 50, "v1")
			require.Equal(t, StoreActionAdded, action)

			action, file := storeStaged(t, store, "rules", installed, tc.priority, tc.content)

			require.Equal(t, tc.want, action)
			if tc.want == StoreActionUnchanged {
				require.Nil(t, file)
				file = installed
			}
			content, err := os.ReadFile(file.Path)
			require.NoError(t, err)
			assert.Equal(t, tc.content, string(content))
			info, err := os.Stat(file.Path)
			require.NoError(t, err)
			assert.Equal(t, mustPermFor(t, KindRulesfile), info.Mode().Perm())
			if file.Path != installed.Path {
				assert.NoFileExists(t, installed.Path, "a moved artifact must not stay at its old priority")
			}
			entries, err := os.ReadDir(filepath.Dir(file.Path))
			require.NoError(t, err)
			assert.Len(t, entries, 2, "only the artifact and the staging directory")
		})
	}
}

// Two downloads of the same artifact each have a file of their own: the one that is stored installs
// its own bytes, whatever the other has written.
func TestDownloads_DoNotShareAFile(t *testing.T) {
	store := newDiskStore(t)
	result := stage(t, store, KindRulesfile, "first")
	defer result.Discard()
	second := stage(t, store, KindRulesfile, "s")
	require.NotEqual(t, result.StagedPath, second.StagedPath)

	_, file, err := store.Store(t.Context(), nil, "rules", 50, KindRulesfile, MediumOCI, result)

	require.NoError(t, err)
	intact, err := store.Verify(t.Context(), file)
	require.NoError(t, err)
	assert.True(t, intact)
	second.Discard()
	assert.Empty(t, stagedFiles(t, file.Path))
}

func TestLocalStore_StoreRemovesStagedFileItCannotInstall(t *testing.T) {
	fsys := fsfake.NewMockFileSystem()
	store := &LocalStore{FS: fsys, Dirs: DefaultArtifactDirs()}
	result, err := download(store, KindRulesfile, func(io.Writer) (string, error) {
		return sha256hex(nil), nil
	})
	require.NoError(t, err)
	fsys.RenameErr = errors.New("read-only file system")

	action, file, err := store.Store(t.Context(), nil, "rules", 50, KindRulesfile, MediumOCI, result)

	require.ErrorIs(t, err, fsys.RenameErr)
	assert.Equal(t, StoreActionNone, action)
	assert.Nil(t, file)
	assert.Empty(t, fsys.Files)
}

func TestLocalStore_ClosesTheFilesItOpens(t *testing.T) {
	store := newDiskStore(t)
	_, installed := storeStaged(t, store, "rules", nil, 50, "v1")

	assertLeavesNoFileOpen(t, func() {
		intact, err := store.Verify(t.Context(), installed)
		require.NoError(t, err)
		require.True(t, intact)
		stage(t, store, KindRulesfile, "v2").Discard()
		_, err = download(store, KindRulesfile, func(io.Writer) (string, error) {
			return "", errors.New("connection reset")
		})
		require.Error(t, err)
	})
}

// A download that fails leaves no file, and discarding it afterwards is harmless.
func TestDownload_ThatFailsLeavesNoFile(t *testing.T) {
	store := newDiskStore(t)
	reset := errors.New("connection reset")

	result, err := download(store, KindRulesfile, func(dst io.Writer) (string, error) {
		_, _ = io.WriteString(dst, "half a rulesf")
		return "of what arrived", reset
	})

	require.ErrorIs(t, err, reset)
	assert.Empty(t, result)
	result.Discard()
	assert.Empty(t, stagedFiles(t, filepath.Join(store.Dirs.Rulesfile, "any")))
}

// A download whose file cannot be closed was not written in full: it fails, and leaves no file.
func TestDownload_ThatCannotBeClosedFailsAndLeavesNoFile(t *testing.T) {
	mock := fsfake.NewMockFileSystem()
	store := &LocalStore{FS: mock, Dirs: DefaultArtifactDirs()}
	full := errors.New("no space left on device")

	result, err := download(store, KindRulesfile, func(dst io.Writer) (string, error) {
		_, err := io.WriteString(dst, "rules")
		mock.WriteErr = full // fails the close
		return sha256hex([]byte("rules")), err
	})

	require.ErrorIs(t, err, full)
	assert.Empty(t, result)
	assert.Empty(t, mock.Files)
}

// A file that cannot be read in full has no hash: it is not reported as changed, which would have it
// installed again over whatever is wrong with it.
func TestLocalStore_VerifyFailsOnFileItCannotRead(t *testing.T) {
	store := newDiskStore(t)

	intact, err := store.Verify(t.Context(), &File{Path: t.TempDir(), ContentHash: sha256hex(nil)})

	require.ErrorIs(t, err, syscall.EISDIR)
	assert.False(t, intact)
}

// Nothing tracked, or a tracked file that is gone, is not an error: it is installed again.
func TestLocalStore_VerifyOfMissingFile(t *testing.T) {
	store := newDiskStore(t)

	for _, file := range []*File{nil, {Path: filepath.Join(t.TempDir(), "gone"), ContentHash: sha256hex(nil)}} {
		intact, err := store.Verify(t.Context(), file)
		require.NoError(t, err)
		assert.False(t, intact)
	}
}

func TestLocalStore_ScanAllDiscardsDownloads_SkipsKindWithoutDirectory(t *testing.T) {
	fsys := fsfake.NewMockFileSystem()
	unrelated := strings.Replace(StagingPattern(""), "*", "unrelated", 1)
	fsys.Files[unrelated] = nil

	scanAll(t, &LocalStore{FS: fsys})

	assert.Contains(t, fsys.Files, unrelated, "a file under the working directory is not a staged artifact")
}

// The name of a staged file does not grow with the name of the artifact: an artifact whose own file
// name is as long as a file name can be (255 bytes, as on the filesystems Falco runs on) is still staged.
func TestDownload_OfArtifactWithLongestName(t *testing.T) {
	store := newDiskStore(t)
	short, err := ArtifactPath(store.Dirs, "a", 50, MediumOCI, KindRulesfile)
	require.NoError(t, err)
	name := strings.Repeat("a", 255-len(filepath.Base(short))+1)

	action, file := storeStaged(t, store, name, nil, 50, "v1")

	require.Equal(t, StoreActionAdded, action)
	require.Len(t, filepath.Base(file.Path), 255)
}

func TestLocalStore_ScanAllDiscardsDownloads_GoesOnAfterAFileItCannotRemove(t *testing.T) {
	fsys := fsfake.NewMockFileSystem()
	store := &LocalStore{FS: fsys, Dirs: DefaultArtifactDirs()}
	var stuck, removable []string
	for _, kind := range []Kind{KindPlugin, KindRulesfile} {
		for _, paths := range []*[]string{&stuck, &removable} {
			staged := stage(t, store, kind, "interrupted")
			*paths = append(*paths, staged.StagedPath)
		}
	}
	fsys.RemoveErrFor = map[string]error{stuck[0]: errors.New("busy"), stuck[1]: errors.New("busy")}

	scanAll(t, store)

	for _, path := range removable {
		assert.NotContains(t, fsys.Files, path)
	}
}

func TestLocalStore_ScanAllDiscardsDownloads_KeepsInstalledFiles(t *testing.T) {
	store := newDiskStore(t)
	installed := map[Kind]string{}
	kinds := []Kind{KindPlugin, KindRulesfile, KindConfig}
	leftovers := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		medium := MediumInline
		if kind == KindPlugin {
			medium = MediumOCI
		}
		staged := stage(t, store, kind, "interrupted")
		leftovers = append(leftovers, staged.StagedPath)
		_, file, err := store.Store(t.Context(), nil, "installed", 50, kind, medium,
			FetchResult{Content: []byte("x"), ContentHash: sha256hex([]byte("x"))})
		require.NoError(t, err)
		installed[kind] = file.Path
	}

	scanAll(t, store)

	for _, path := range leftovers {
		assert.NoFileExists(t, path)
	}
	for _, path := range installed {
		assert.FileExists(t, path)
	}
}

// A leftover download is discarded even when the installed files cannot be read.
func TestLocalStore_ScanAllDiscardsDownloads_WhenTheScanFails(t *testing.T) {
	store := newDiskStore(t)
	staged := stage(t, store, KindRulesfile, "interrupted")
	path, err := ArtifactPath(store.Dirs, "rules", 50, MediumInline, KindRulesfile)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(path, 0o700)) // named as a rulesfile, and cannot be hashed

	_, err = store.ScanAll(t.Context(), KindRulesfile)

	require.ErrorIs(t, err, syscall.EISDIR)
	assert.NoFileExists(t, staged.StagedPath)
}

// The content cannot be compressed, so the layer is as large as the plugin: neither can be held in memory.
func TestManager_EnsureBlob_DoesNotHoldArtifactInMemory(t *testing.T) {
	content := make([]byte, largeArtifactSize)
	_, err := rand.Read(content)
	require.NoError(t, err)
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: string(content)})
	manager, cache, _ := newStreamingManager(t, layer)
	var path string
	var allocated uint64

	assertLeavesNoFileOpen(t, func() {
		allocated = testio.AllocatedBy(func() {
			path, err = manager.EnsureBlob(t.Context(), "large", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)
		})
	})

	require.NoError(t, err)
	assert.Less(t, allocated, uint64(maxStreamingAlloc))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.EqualValues(t, len(content), info.Size())
	assertNoTemporaryFiles(t, cache.Dir())
}

func TestManager_EnsureBlob_FailureLeavesNothingCached(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: string(bytes.Repeat([]byte("falco"), 1<<16))})
	for _, tc := range []struct {
		name    string
		layer   []byte
		breakIt func(*pullerfake.MockOCIPuller)
		wantErr string
	}{
		{name: "truncated layer", layer: layer[:len(layer)/2], wantErr: "extract from OCI layer"},
		// The first of two files is already extracted when the second is found.
		{name: "two files", layer: testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"}, testio.TarEntry{Name: "other.so", Body: "falco"}), wantErr: "extract from OCI layer"},
		{name: "pull error", layer: layer, wantErr: "registry unreachable", breakIt: func(m *pullerfake.MockOCIPuller) {
			m.PullErr = errors.New("registry unreachable")
		}},
		{name: "another digest", layer: layer, wantErr: "does not match expected digest", breakIt: func(m *pullerfake.MockOCIPuller) {
			m.Result.RootDigest = "sha256:" + strings.Repeat("b", 64)
		}},
		{name: "another type", layer: layer, wantErr: "cannot be installed as a", breakIt: func(m *pullerfake.MockOCIPuller) {
			m.Result.Type = puller.Rulesfile
		}},
		{name: "no result", layer: layer, wantErr: "nil result", breakIt: func(m *pullerfake.MockOCIPuller) {
			m.Result, m.AllowNilResult = nil, true
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, cache, mock := newStreamingManager(t, tc.layer)
			if tc.breakIt != nil {
				tc.breakIt(mock)
			}

			var err error
			assertLeavesNoFileOpen(t, func() {
				_, err = manager.EnsureBlob(t.Context(), "broken", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)
			})

			require.ErrorContains(t, err, tc.wantErr)
			_, ok := cache.Lookup(string(KindPlugin), "test-namespace", "broken", "linux-amd64")
			assert.False(t, ok)
			// Neither a file nor the directory it would have been in.
			left, err := filepath.Glob(filepath.Join(cache.Dir(), artifactcache.BlobsDir, "*", "*"))
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
}

// sweepingPuller sweeps the cache while the layer is being pulled.
type sweepingPuller struct {
	*pullerfake.MockOCIPuller
	cache *artifactcache.Cache
	swept int
}

func (p *sweepingPuller) Pull(ctx context.Context, ref, goos, goarch string, creds auth.CredentialFunc, opts *puller.RegistryOptions, dst io.Writer) (*puller.RegistryResult, error) {
	removed, err := p.cache.Sweep(ctx)
	if err != nil {
		return nil, err
	}
	p.swept += removed
	return p.MockOCIPuller.Pull(ctx, ref, goos, goarch, creds, opts, dst)
}

// The blob of the previous revision is evicted while the new one is pulled into the same directory:
// the sweep leaves the file being written, and the directory that holds it.
func TestManager_EnsureBlob_SurvivesSweepOfItsDirectory(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"})
	cache := artifactcache.NewCache(t.TempDir(), artifactcache.WithEvictionGracePeriod(time.Nanosecond))
	require.NoError(t, cache.Load())
	mock := &pullerfake.MockOCIPuller{LayerContent: layer, Result: &puller.RegistryResult{RootDigest: testDigest, Type: puller.Plugin}}
	sweeping := &sweepingPuller{MockOCIPuller: mock, cache: cache}
	cl := fake.NewClientBuilder().WithScheme(createTestScheme(t)).Build()
	manager := NewManagerWithOptions(cl, "test-namespace", WithOCIPuller(sweeping))
	oldPath, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)
	require.NoError(t, err)
	require.NoError(t, cache.RemoveAll(string(KindPlugin), "test-namespace", "plugin"))
	newDigest := "sha256:" + strings.Repeat("b", 64)
	mock.Result.RootDigest = newDigest

	newPath, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, "linux", "amd64", cache, newDigest)

	require.NoError(t, err)
	require.Equal(t, 1, sweeping.swept, "the previous blob is evicted during the pull")
	require.Equal(t, filepath.Dir(oldPath), filepath.Dir(newPath))
	require.NoFileExists(t, oldPath)
	require.FileExists(t, newPath)
}

func streamingArtifact() *commonv1alpha1.OCIArtifact {
	return &commonv1alpha1.OCIArtifact{Image: commonv1alpha1.ImageSpec{Repository: "test/plugin", Tag: "latest"}}
}

func newStreamingManager(t *testing.T, layer []byte) (*Manager, *artifactcache.Cache, *pullerfake.MockOCIPuller) {
	t.Helper()
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	mock := &pullerfake.MockOCIPuller{LayerContent: layer, Result: &puller.RegistryResult{RootDigest: testDigest, Type: puller.Plugin}}
	cl := fake.NewClientBuilder().WithScheme(createTestScheme(t)).Build()
	return NewManagerWithOptions(cl, "test-namespace", WithOCIPuller(mock)), cache, mock
}

// assertNoTemporaryFiles fails when the cache in dir holds a file that is not a blob: every blob has
// next to it the file that records its mode.
func assertNoTemporaryFiles(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(filepath.Join(dir, artifactcache.BlobsDir), func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && !strings.HasSuffix(path, artifactcache.PermSuffix) {
			assert.FileExists(t, path+artifactcache.PermSuffix)
		}
		return err
	}))
}

// The file of a rulesfile is read for its requirements before the rulesfile is served. It is pulled
// once: what was pulled to be read is what is then served. Until it is served, the cache goes on
// serving the revision before it.
func TestManager_FetchContentPullsWhatEnsureBlobServes(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	mock := &pullerfake.MockOCIPuller{RulesContent: []byte("- rule: old\n")}
	cl := fake.NewClientBuilder().WithScheme(createTestScheme(t)).Build()
	manager := NewManagerWithOptions(cl, "test-namespace", WithOCIPuller(mock))
	oldPath, err := manager.EnsureBlob(t.Context(), "rules", streamingArtifact(), KindRulesfile, "", "", cache, testDigest)
	require.NoError(t, err)
	newDigest := "sha256:" + strings.Repeat("b", 64)
	mock.RulesContent = []byte("- rule: new\n")

	content, err := manager.FetchContent(t.Context(), streamingArtifact(), newDigest, cache)

	require.NoError(t, err)
	assert.Equal(t, "- rule: new\n", string(content))
	served, ok := cache.Lookup(string(KindRulesfile), "test-namespace", "rules", "")
	require.True(t, ok)
	assert.Equal(t, oldPath, served, "reading the new revision must not serve it")
	again, err := manager.FetchContent(t.Context(), streamingArtifact(), newDigest, cache)
	require.NoError(t, err)
	assert.Equal(t, content, again)

	newPath, err := manager.EnsureBlob(t.Context(), "rules", streamingArtifact(), KindRulesfile, "", "", cache, newDigest)

	require.NoError(t, err)
	served, ok = cache.Lookup(string(KindRulesfile), "test-namespace", "rules", "")
	require.True(t, ok)
	assert.Equal(t, newPath, served)
	assert.Len(t, mock.PullCalls, 2, "one pull for each revision")
	assertNoTemporaryFiles(t, cache.Dir())
}

func TestManager_FetchContentFailureLeavesNothingCached(t *testing.T) {
	cache := artifactcache.NewCache(t.TempDir())
	require.NoError(t, cache.Load())
	mock := &pullerfake.MockOCIPuller{PullErr: errors.New("registry unreachable")}
	cl := fake.NewClientBuilder().WithScheme(createTestScheme(t)).Build()
	manager := NewManagerWithOptions(cl, "test-namespace", WithOCIPuller(mock))

	content, err := manager.FetchContent(t.Context(), streamingArtifact(), testDigest, cache)

	require.ErrorContains(t, err, "registry unreachable")
	assert.Nil(t, content)
	left, err := filepath.Glob(filepath.Join(cache.Dir(), artifactcache.BlobsDir, "*", "*"))
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestLocalStore_StoreRemovesStagedContentWhenMoveFails(t *testing.T) {
	store, mockFS := newTestStore()
	old := FetchResult{Content: []byte("old"), ContentHash: sha256hex([]byte("old"))}
	_, current, err := store.Store(t.Context(), nil, "test", 50, KindRulesfile, MediumInline, old)
	require.NoError(t, err)
	moveErr := errors.New("cannot move")
	mockFS.RenameErrFor = map[string]error{current.Path: moveErr}

	_, _, err = store.Store(t.Context(), current, "test", 60, KindRulesfile, MediumInline,
		FetchResult{Content: []byte("new"), ContentHash: sha256hex([]byte("new"))})

	require.ErrorIs(t, err, moveErr)
	staged, err := mockFS.Glob(StagingPattern(store.Dirs.Rulesfile))
	require.NoError(t, err)
	assert.Empty(t, staged)
}

// The error of an artifact that cannot be stored is reported in the status of every node it fails
// on, where the same cause must read the same: on every node and at every attempt, though each
// stages a file with a name of its own.
func TestLocalStore_StoreFailureReadsTheSameEveryTime(t *testing.T) {
	content := FetchResult{Content: []byte("rules"), ContentHash: sha256hex([]byte("rules"))}
	attempt := func(store *LocalStore) string {
		_, _, err := store.Store(t.Context(), nil, "rules", 50, KindRulesfile, MediumInline, content)
		require.Error(t, err)
		return err.Error()
	}

	t.Run("file cannot be staged", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes to any directory")
		}
		store := newDiskStore(t)
		staging := filepath.Dir(StagingPattern(store.Dirs.Rulesfile))
		require.NoError(t, os.MkdirAll(staging, 0o750))
		require.NoError(t, os.Chmod(staging, 0o500))
		t.Cleanup(func() { _ = os.Chmod(staging, 0o700) })

		first := attempt(store)
		assert.Contains(t, first, "permission denied")
		assert.Equal(t, first, attempt(store))
	})
	t.Run("file cannot be put in place", func(t *testing.T) {
		store := newDiskStore(t)
		final := mustArtifactPath(t, store.Dirs, "rules", 50, MediumInline, KindRulesfile)
		require.NoError(t, os.MkdirAll(filepath.Join(final, "in the way"), 0o750))

		first := attempt(store)
		assert.Contains(t, first, "put artifact at "+final+": ")
		assert.Equal(t, first, attempt(store))
	})
}

func TestManager_EnsureBlob_PullsWithRegistryOptions(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"})
	manager, cache, mock := newStreamingManager(t, layer)
	plain := true
	art := streamingArtifact()
	art.Registry = &commonv1alpha1.RegistryConfig{PlainHTTP: &plain}

	_, err := manager.EnsureBlob(t.Context(), "plugin", art, KindPlugin, "linux", "amd64", cache, testDigest)

	require.NoError(t, err)
	require.Len(t, mock.PullCalls, 1)
	require.NotNil(t, mock.PullCalls[0].Opts)
	assert.True(t, mock.PullCalls[0].Opts.PlainHTTP)
}

// unwritableFS creates files that cannot be written, and that close without an error.
type unwritableFS struct{ filesystem.FileSystem }

type unwritableFile struct{ io.WriteCloser }

func (unwritableFile) Write([]byte) (int, error) { return 0, errors.New("input/output error") }

func (f unwritableFS) CreateTemp(dir, pattern string, perm fs.FileMode) (io.WriteCloser, string, error) {
	file, path, err := f.FileSystem.CreateTemp(dir, pattern, perm)
	return unwritableFile{file}, path, err
}

// Content that could not be written is not installed, even when its file closes.
func TestLocalStore_StoreFailsWhenContentCannotBeWritten(t *testing.T) {
	mock := fsfake.NewMockFileSystem()
	store := &LocalStore{FS: unwritableFS{mock}, Dirs: DefaultArtifactDirs()}

	action, file, err := store.Store(t.Context(), nil, "rules", 50, KindRulesfile, MediumInline,
		FetchResult{Content: []byte("rules"), ContentHash: sha256hex([]byte("rules"))})

	require.ErrorContains(t, err, "input/output error")
	assert.Equal(t, StoreActionNone, action)
	assert.Nil(t, file)
	assert.Empty(t, mock.Files)
}

// What failed is the download, whatever closing its file makes of it afterwards.
func TestDownload_ReportsItsErrorBeforeCloseError(t *testing.T) {
	mock := fsfake.NewMockFileSystem()
	store := &LocalStore{FS: mock, Dirs: DefaultArtifactDirs()}
	reset := errors.New("connection reset")

	_, err := download(store, KindRulesfile, func(io.Writer) (string, error) {
		mock.WriteErr = errors.New("no space left on device") // fails the close
		return "", reset
	})

	require.ErrorIs(t, err, reset)
}

func TestManager_FetchContentPullsWithCredentialsOfSecret(t *testing.T) {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "pull-secret", Namespace: "test-namespace"},
		Data: map[string][]byte{
			commonv1alpha1.SecretUsernameKey: []byte("user"),
			commonv1alpha1.SecretPasswordKey: []byte("pass"),
		},
	}
	mock := &pullerfake.MockOCIPuller{}
	cl := fake.NewClientBuilder().WithScheme(createTestScheme(t)).WithObjects(secret).Build()
	manager := NewManagerWithOptions(cl, "test-namespace", WithOCIPuller(mock))
	art := streamingArtifact()
	art.Registry = &commonv1alpha1.RegistryConfig{
		Auth: &commonv1alpha1.RegistryAuth{SecretRef: &commonv1alpha1.SecretRef{Name: "pull-secret"}},
	}

	_, err := manager.FetchContent(t.Context(), art, testDigest, nil)

	require.NoError(t, err)
	require.Len(t, mock.PullCalls, 1)
	require.NotNil(t, mock.PullCalls[0].Creds)
	got, err := mock.PullCalls[0].Creds(t.Context(), ResolveRegistryHost(art))
	require.NoError(t, err)
	assert.Equal(t, "user", got.Username)
	assert.Equal(t, "pass", got.Password)
}

// The digest becomes part of the path of the blob. What is not a digest is refused, so that it
// cannot name a file outside the cache for the artifact server to serve.
func TestManager_RefusesDigestThatIsNotOne(t *testing.T) {
	manager, cache, mock := newStreamingManager(t, nil)
	art := streamingArtifact()
	outside := "../../../../outside"
	for _, target := range []string{
		artifactcache.BlobPath(cache.Dir(), string(KindPlugin), ResolveReference(art), outside, "linux", "amd64"),
		artifactcache.BlobPath(cache.Dir(), string(KindRulesfile), ResolveReference(art), outside, "", ""),
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o750))
		require.NoError(t, os.WriteFile(target, []byte("not an artifact"), 0o600))
	}

	_, err := manager.EnsureBlob(t.Context(), "plugin", art, KindPlugin, "linux", "amd64", cache, outside)
	require.ErrorContains(t, err, "pin OCI reference")
	content, err := manager.FetchContent(t.Context(), art, outside, cache)
	require.ErrorContains(t, err, "pin OCI reference")

	assert.Empty(t, content)
	assert.Empty(t, mock.PullCalls)
	_, ok := cache.Lookup(string(KindPlugin), "test-namespace", "plugin", "linux-amd64")
	assert.False(t, ok)
}

// A file that cannot be written says nothing about the layer it comes from.
func TestManager_PullReportsWriteFailureAsOne(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"})
	manager, _, _ := newStreamingManager(t, layer)

	pinnedRef, err := pinnedReference(streamingArtifact(), testDigest)
	require.NoError(t, err)

	err = manager.pullFile(t.Context(), streamingArtifact(), pinnedRef, KindPlugin, testDigest, "linux", "amd64", nil, testio.FullWriter{})

	require.ErrorIs(t, err, testio.ErrFull)
	assert.Contains(t, err.Error(), "write artifact from ")
	assert.NotContains(t, err.Error(), "extract from OCI layer")
}

// What an artifact is comes before what is wrong with its layer: an artifact of another type is
// refused as one, though its layer is not what a rulesfile is extracted from either.
func TestManager_EnsureBlob_RefusesArtifactOfAnotherTypeBeforeItsLayer(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"}, testio.TarEntry{Name: "other.so", Body: "falco"})
	manager, cache, _ := newStreamingManager(t, layer)

	_, err := manager.EnsureBlob(t.Context(), "rules", streamingArtifact(), KindRulesfile, "", "", cache, testDigest)

	require.EqualError(t, err, `pulled OCI artifact of type "plugin" cannot be installed as a Rulesfile`)
}

func TestManager_RecordsModeOfKindNextToBlob(t *testing.T) {
	manager, cache, _ := newStreamingManager(t, testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"}))
	plugin, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)
	require.NoError(t, err)
	assert.Equal(t, mustPermFor(t, KindPlugin), artifactcache.ReadPerm(plugin))

	manager, cache, mock := newStreamingManager(t, nil)
	mock.Result, mock.RulesContent = nil, []byte("- rule: r\n")
	_, err = manager.FetchContent(t.Context(), streamingArtifact(), testDigest, cache)
	require.NoError(t, err)
	rules, err := manager.EnsureBlob(t.Context(), "rules", streamingArtifact(), KindRulesfile, "", "", cache, testDigest)
	require.NoError(t, err)
	assert.Equal(t, mustPermFor(t, KindRulesfile), artifactcache.ReadPerm(rules))
}

func TestStagingDirectory_IsPrivate(t *testing.T) {
	store := newDiskStore(t)
	staged := stage(t, store, KindRulesfile, "v1")
	defer staged.Discard()

	info, err := os.Stat(filepath.Dir(staged.StagedPath))

	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestStagingDirectory_CannotBeCreated(t *testing.T) {
	mock := fsfake.NewMockFileSystem()
	mock.MkdirErr = errors.New("read-only file system")

	_, err := download(&LocalStore{FS: mock, Dirs: DefaultArtifactDirs()}, KindRulesfile, nil)

	require.EqualError(t, err, "create artifact staging directory: read-only file system")
}

// shortWriter writes less than it is given, and reports no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) / 2, nil }

func TestFailingWriter_ShortWriteIsAFailure(t *testing.T) {
	out := &failingWriter{Writer: shortWriter{}}

	_, err := io.Copy(out, strings.NewReader("content"))

	require.ErrorIs(t, err, io.ErrShortWrite)
	assert.True(t, out.failed)
}

// A writer that reports an error has failed, however much it says it wrote.
func TestFailingWriter_ErrorIsAFailure(t *testing.T) {
	out := &failingWriter{Writer: errAfterWrite{}}

	_, err := out.Write([]byte("content"))

	require.Error(t, err)
	assert.True(t, out.failed)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type closeTrackingBody struct {
	io.Reader
	closed bool
}

func (b *closeTrackingBody) Close() error {
	b.closed = true
	return nil
}

// The connection of a download goes back to the pool, or is closed, whatever became of the download.
func TestFetcher_FetchOCI_ClosesResponseBody(t *testing.T) {
	for name, tc := range map[string]struct {
		status     int
		digest     string
		unwritable bool
	}{
		"downloaded":         {http.StatusOK, testFetchDigest, false},
		"unconfirmed digest": {http.StatusOK, "", false},
		"server unavailable": {http.StatusServiceUnavailable, "", false},
		"unwritable file":    {http.StatusOK, testFetchDigest, true},
	} {
		t.Run(name, func(t *testing.T) {
			body := &closeTrackingBody{Reader: strings.NewReader("artifact bytes")}
			f := downloading(t, &Fetcher{ServerURL: "http://artifacts.test", HTTPClient: &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					header := http.Header{}
					header.Set(ArtifactDigestHeader, tc.digest)
					return &http.Response{StatusCode: tc.status, Header: header, Body: body}, nil
				}),
			}})
			if tc.unwritable {
				f.FS = unwritableFS{FileSystem: f.FS}
			}

			_, _ = f.FetchOCI(t.Context(), "ns", "name", KindRulesfile, testFetchDigest)

			assert.True(t, body.closed)
		})
	}
}

// The blob FetchContent pulls is opened to be read, and closed once it is.
func TestManager_FetchContent_ClosesTheBlobItReads(t *testing.T) {
	manager, cache, mock := newStreamingManager(t, nil)
	mock.Result, mock.RulesContent = nil, []byte("- rule: r\n")

	assertLeavesNoFileOpen(t, func() {
		content, err := manager.FetchContent(t.Context(), streamingArtifact(), testDigest, cache)
		require.NoError(t, err)
		require.Equal(t, "- rule: r\n", string(content))
	})
}

// An artifact that is neither the revision nor the type asked for is refused as another revision.
func TestManager_EnsureBlob_ReportsAnotherDigestBeforeAnotherType(t *testing.T) {
	manager, cache, mock := newStreamingManager(t, testio.TarGz(testio.TarEntry{Name: "rules.yaml", Body: "x"}))
	mock.Result = &puller.RegistryResult{RootDigest: "sha256:" + strings.Repeat("b", 64), Type: puller.Rulesfile}

	_, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)

	require.ErrorContains(t, err, "does not match expected digest")
}

// A platform is used only when it is given in full: half of one is no platform, for the pull and for
// the index of the cache alike.
func TestManager_EnsureBlob_HalfAPlatformIsNoPlatform(t *testing.T) {
	for name, platform := range map[string][2]string{"no arch": {"plan9", ""}, "no os": {"", "wasm"}} {
		t.Run(name, func(t *testing.T) {
			manager, cache, mock := newStreamingManager(t, testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"}))

			path, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, platform[0], platform[1], cache, testDigest)

			require.NoError(t, err)
			require.Len(t, mock.PullCalls, 1)
			assert.Equal(t, runtime.GOOS, mock.PullCalls[0].OS)
			assert.Equal(t, runtime.GOARCH, mock.PullCalls[0].Arch)
			indexed, ok := cache.Lookup(string(KindPlugin), "test-namespace", "plugin", "")
			require.True(t, ok)
			assert.Equal(t, path, indexed)
		})
	}
}

type errAfterWrite struct{}

func (errAfterWrite) Write(p []byte) (int, error) { return len(p), testio.ErrFull }

// A layer that cannot be extracted is reported under the reference of the spec.
func TestManager_EnsureBlob_ExtractErrorNamesTheReference(t *testing.T) {
	layer := testio.TarGz(testio.TarEntry{Name: "plugin.so", Body: "falco"}, testio.TarEntry{Name: "other.so", Body: "falco"})
	manager, cache, _ := newStreamingManager(t, layer)

	_, err := manager.EnsureBlob(t.Context(), "plugin", streamingArtifact(), KindPlugin, "linux", "amd64", cache, testDigest)

	require.EqualError(t, err, `extract from OCI layer "`+ResolveReference(streamingArtifact())+`": multiple regular files found in tar archive`)
}
