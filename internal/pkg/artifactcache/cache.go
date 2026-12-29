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

// Package artifactcache manages the on-disk layout for the central OCI artifact cache
// shared between the instance-level aggregator controllers (writers) and the artifact
// HTTP server (reader). Both run as goroutines in the same process.
//
// Blob content is content-addressed on disk:
//
//	blobs/{type}/{safe-oci-ref}/{digest}-{os}-{arch}   extracted binary (plugins, platform-specific)
//	blobs/{type}/{safe-oci-ref}/{digest}               extracted binary (rulesfiles, platform-agnostic)
//	blobs/.../<blobname>.perm                          decimal fs.FileMode companion file
//
// The index mapping (namespace, name, platform) to its current blob path is owned by the
// Cache type (index.go): an in-memory map backed by a single index.json snapshot file for
// restart resilience, with reference-counted eviction of superseded/removed blobs and a
// periodic Sweeper (sweep.go) as a backstop against orphans.
package artifactcache

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
)

const (
	BlobsDir   = "blobs"
	PermSuffix = ".perm"
)

// BlobPath returns the filesystem path for a cached binary blob.
// For platform-specific artifacts (plugins) pass goos and goarch; for platform-agnostic
// artifacts (rulesfiles) pass empty strings.
func BlobPath(cacheDir, artifactType, ref, digest, goos, goarch string) string {
	platformKey := ""
	if goos != "" && goarch != "" {
		platformKey = goos + "-" + goarch
	}
	return filepath.Join(cacheDir, BlobsDir, strings.ToLower(artifactType), RefToPath(ref), blobName(digest, platformKey))
}

// blobName is the immutable digest/platform identity shared by writes and lookups.
func blobName(digest, platformKey string) string {
	name := strings.ReplaceAll(digest, ":", "-")
	if platformKey != "" {
		name += "-" + platformKey
	}
	return name
}

// publish moves the complete file at tmpPath to blobPath, or removes it when it cannot.
func publish(tmpPath, blobPath string, perm fs.FileMode) error {
	if err := os.Rename(tmpPath, blobPath); err != nil {
		_ = os.Remove(tmpPath)
		// Without the name of the temporary file, which differs at every attempt.
		return fmt.Errorf("put blob at %s: %w", blobPath, filesystem.WithoutPaths(err))
	}
	// Best-effort: clients fall back to 0o755 if the .perm file is missing.
	_ = WritePerm(blobPath, perm)
	return nil
}

// WritePerm records the file mode of the blob at blobPath in its companion .perm file.
func WritePerm(blobPath string, perm fs.FileMode) error {
	return os.WriteFile(blobPath+PermSuffix, []byte(strconv.FormatUint(uint64(perm), 10)), 0o600)
}

// ReadPerm reads the file mode from the companion .perm file.
// Returns 0o755 if the file is absent or cannot be parsed.
func ReadPerm(blobPath string) fs.FileMode {
	if data, err := os.ReadFile(blobPath + PermSuffix); err == nil { //nolint:gosec // blobPath is derived from BlobPath(), not raw external input
		if p, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32); err == nil {
			return fs.FileMode(p)
		}
	}
	return 0o755
}

// RefToPath converts an OCI reference to a safe directory name by replacing characters
// that are illegal or ambiguous in filesystem paths.
// Example: "ghcr.io/falcosecurity/plugins/cloudtrail:0.12.0" becomes "ghcr.io-falcosecurity-plugins-cloudtrail-0.12.0".
func RefToPath(ref string) string {
	return strings.NewReplacer("/", "-", ":", "-", "@", "-").Replace(ref)
}

// Ensure makes a blob available and registers its CR reference as one cache operation.
// Reusing a blob cancels eviction under the same lock as the sweeper. A missing blob is
// written by fetch, outside the lock, to a file of its own, which is then moved into place with
// perm recorded and indexed together. What fetch has written is discarded when it fails. If
// fetching or persisting fails, the previous index/reference remains intact; a file left behind
// by a process that stopped is swept later.
func (c *Cache) Ensure(artifactType, namespace, name, platformKey, blobPath string, perm fs.FileMode,
	fetch func(dst io.Writer) error,
) error {
	key := indexKey{artifactType, namespace, name, platformKey}
	if found, err := c.acquireExisting(key, blobPath); found || err != nil {
		return err
	}
	return c.fetchBlob(blobPath, perm, fetch, func() error { return c.setLocked(key, blobPath) })
}

// Content returns the content of a blob, which fetch writes first when the blob is not there, as for
// Ensure. It records no reference to the blob: Ensure does, when it finds it. Until then a sweep
// removes it like any blob without a reference, and a later call fetches it again.
func (c *Cache) Content(blobPath string, perm fs.FileMode, fetch func(dst io.Writer) error) ([]byte, error) {
	// A sweep that removes the blob meanwhile leaves this read either all of it or nothing.
	if content, err := os.ReadFile(blobPath); !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // blobPath is derived from BlobPath(), not raw external input
		return content, err
	}
	// Opened under the lock, where no sweep can remove the blob first, and read once the lock is
	// released: a file that is open can be read to its end even when it is removed.
	var blob *os.File
	err := c.fetchBlob(blobPath, perm, fetch, func() (err error) {
		blob, err = os.Open(blobPath) //nolint:gosec // blobPath is derived from BlobPath(), not raw external input
		return err
	})
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	return io.ReadAll(blob)
}

// fetchBlob writes what fetch writes to a file of its own next to blobPath, outside the lock, then
// moves it to blobPath and calls published, both under the lock. It leaves nothing behind when the
// blob cannot be fetched or put in place; a blob in place when published fails stays until a sweep.
//
// The directory of a blob is removed when it holds no file: by a sweep, by the removal of the last
// blob in it and here. All hold the lock, and so does the creation of the directory and of the file
// in it, so that the directory cannot go between the two.
func (c *Cache) fetchBlob(blobPath string, perm fs.FileMode, fetch func(dst io.Writer) error, published func() error) error {
	tmp, tmpPath, err := c.createTemp(filepath.Dir(blobPath))
	if err != nil {
		return fmt.Errorf("create blob file: %w", err)
	}
	err = fetch(tmp)
	// A file that cannot be closed was not written in full.
	if closeErr := tmp.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("close blob: %w", closeErr)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.fetching, tmpPath)
	if err == nil {
		// publish removes the file when it cannot move it.
		if err = publish(tmpPath, blobPath, perm); err == nil {
			return published()
		}
	} else {
		_ = os.Remove(tmpPath)
	}
	_ = os.Remove(filepath.Dir(blobPath))
	return err
}

// createTemp creates the file a blob of dir is fetched into, and dir with it. A sweep leaves the
// file alone until fetchBlob is done with it.
func (c *Cache) createTemp(dir string) (io.WriteCloser, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, "", err
	}
	tmp, path, err := filesystem.OS{}.CreateTemp(dir, ".blob.tmp-*", 0o600)
	if err != nil {
		_ = os.Remove(dir)
		return nil, "", err
	}
	c.fetching[path] = struct{}{}
	return tmp, path, nil
}

// acquireExisting checks the actual file and publishes its reference before eviction can
// intervene. This also recovers unindexed blobs left by an interrupted snapshot write.
func (c *Cache) acquireExisting(key indexKey, blobPath string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Stat(blobPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat cached blob: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("cached blob %q is not a regular file", blobPath)
	}
	return true, c.setLocked(key, blobPath)
}
