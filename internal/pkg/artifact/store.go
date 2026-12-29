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
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"sigs.k8s.io/controller-runtime/pkg/log"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
	"github.com/falcosecurity/falco-operator/internal/pkg/mounts"
)

// ArtifactDirs holds the on-disk directories where each artifact type is stored.
type ArtifactDirs struct {
	Plugin    string
	Rulesfile string
	Config    string
}

// DefaultArtifactDirs returns the production mount-point directories.
func DefaultArtifactDirs() ArtifactDirs {
	return ArtifactDirs{
		Plugin:    mounts.PluginDirPath,
		Rulesfile: mounts.RulesfileDirPath,
		Config:    mounts.ConfigDirPath,
	}
}

// ArtifactStore writes artifact files to the local filesystem with content-hash deduplication
// and removes stale files.
type ArtifactStore interface {
	// Verify returns true if f's file exists on disk and its SHA-256 matches f.ContentHash.
	// A nil f or a missing/corrupted file returns false with a nil error.
	Verify(ctx context.Context, f *File) (bool, error)

	// Store idempotently ensures content is on disk at the correct path for (name, priority, type, medium).
	// current is the previously installed file (nil = nothing tracked for this medium).
	// A non-nil File describes installed state, even on error after a priority move.
	Store(ctx context.Context, current *File, name string, artifactPriority int32,
		kind Kind, medium Medium, result FetchResult) (StoreAction, *File, error)

	// Remove deletes every path listed in installed from disk.
	Remove(ctx context.Context, installed []artifactv1alpha1.InstalledArtifact) error

	// ScanAll discovers every artifact file on disk for kind, grouped by artifact name,
	// by listing the type's directory and parsing each filename, and removes the downloads a
	// previous process left unfinished. It must not be called while anything is being fetched or
	// stored. See scan.go's doc comment.
	ScanAll(ctx context.Context, kind Kind) (map[string][]artifactv1alpha1.InstalledArtifact, error)

	// Read returns the installed bytes at path, including not-found and I/O errors.
	Read(ctx context.Context, path string) ([]byte, error)
}

// LocalStore implements ArtifactStore against the local filesystem.
type LocalStore struct {
	FS   filesystem.FileSystem
	Dirs ArtifactDirs
}

// Store idempotently writes artifact content to the final on-disk path.
// It uses a write-then-rename pattern so the file is never partially visible.
func (s *LocalStore) Store(ctx context.Context, current *File, name string, artifactPriority int32,
	kind Kind, medium Medium, result FetchResult) (StoreAction, *File, error) {
	logger := log.FromContext(ctx)

	// If status points to a file no longer on disk, treat as fresh install.
	if current != nil {
		if ok, err := s.FS.Exists(current.Path); err != nil {
			return StoreActionNone, nil, fmt.Errorf("check existing artifact path: %w", err)
		} else if !ok {
			logger.V(3).Info("Tracked artifact missing from disk; reinstalling", "path", current.Path)
			current = nil
		}
	}

	newPath, err := ArtifactPath(s.Dirs, name, artifactPriority, medium, kind)
	if err != nil {
		return StoreActionNone, nil, err
	}

	// A remembered hash identifies the intended content, not the file's current bytes.
	// Only skip the write when that content is still present at the desired path.
	if current != nil && current.ContentHash == result.ContentHash && current.Path == newPath {
		if ok, err := s.Verify(ctx, current); err == nil && ok {
			return StoreActionUnchanged, nil, nil
		}
	}

	// Priority rename: content is the same but the file needs to move.
	priorityChanged := current != nil && current.ContentHash == result.ContentHash && current.Path != newPath

	// Content that was not downloaded is staged here, now that it is known not to be installed already.
	tmpPath := result.StagedPath
	if tmpPath == "" {
		tmpPath, err = stageFile(s.FS, s.Dirs, kind, func(dst io.Writer) error {
			_, err := dst.Write(result.Content)
			return err
		})
		if err != nil {
			logger.Error(err, "unable to write artifact temp file")
			return StoreActionNone, nil, err
		}
	}
	// Move the existing file first to avoid leaving two active copies.
	var relocated *File
	if current != nil && current.Path != newPath {
		if err := s.FS.Rename(current.Path, newPath); err != nil {
			_ = s.FS.Remove(tmpPath)
			return StoreActionNone, nil, fmt.Errorf("move existing artifact to new priority: %w", err)
		}
		moved := *current
		moved.Path, moved.Priority = newPath, artifactPriority
		relocated = &moved
	}
	if err := s.FS.Rename(tmpPath, newPath); err != nil {
		logger.Error(err, "unable to rename artifact to final path", "tmp", tmpPath, "final", newPath)
		_ = s.FS.Remove(tmpPath)
		// Without the name of the staged file, which differs at every attempt.
		err = fmt.Errorf("put artifact at %s: %w", newPath, filesystem.WithoutPaths(err))
		if relocated != nil {
			return StoreActionPriorityChanged, relocated, err
		}
		return StoreActionNone, nil, err
	}

	newFile := &File{
		Path:        newPath,
		Medium:      medium,
		Priority:    artifactPriority,
		ContentHash: result.ContentHash,
	}

	if current == nil {
		logger.Info("Artifact installed", "path", newPath)
		return StoreActionAdded, newFile, nil
	}
	if priorityChanged {
		logger.Info("Artifact moved due to priority change", "old", current.Path, "new", newPath)
		return StoreActionPriorityChanged, newFile, nil
	}
	logger.Info("Artifact updated", "path", newPath)
	return StoreActionUpdated, newFile, nil
}

// stageFile creates a staged file for an artifact of kind, with what write writes to it and the mode
// of its kind, and returns its path. It leaves no file behind when it fails.
func stageFile(fsys filesystem.FileSystem, dirs ArtifactDirs, kind Kind, write func(dst io.Writer) error) (string, error) {
	info, err := InfoForKind(kind)
	if err != nil {
		return "", err
	}
	pattern := StagingPattern(info.Dir(dirs))
	if err := fsys.MkdirAll(filepath.Dir(pattern), 0o700); err != nil {
		return "", fmt.Errorf("create artifact staging directory: %w", err)
	}
	file, path, err := fsys.CreateTemp(filepath.Dir(pattern), filepath.Base(pattern), info.Perm)
	if err != nil {
		return "", err
	}
	err = write(file)
	// A file that cannot be closed was not written in full.
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = fsys.Remove(path)
		return "", err
	}
	return path, nil
}

// discardStaged removes the staged files of the artifacts of a kind. A file that cannot be removed
// only wastes space, so it is logged and left there.
func (s *LocalStore) discardStaged(ctx context.Context, info *KindInfo) {
	dir := info.Dir(s.Dirs)
	if dir == "" {
		return // a relative pattern would look in the working directory
	}
	leftovers, err := s.FS.Glob(StagingPattern(dir))
	if err != nil {
		log.FromContext(ctx).Error(err, "unable to list leftover staged artifacts", "kind", info.Kind)
		return
	}
	for _, path := range leftovers {
		if err := s.FS.Remove(path); err != nil {
			log.FromContext(ctx).Error(err, "unable to remove leftover staged artifact", "path", path)
		}
	}
}

// Verify returns true if the on-disk file at f.Path exists and its SHA-256 matches f.ContentHash.
// Returns false (nil error) when f is nil, the file is absent, or the hash does not match.
func (s *LocalStore) Verify(_ context.Context, f *File) (bool, error) {
	if f == nil {
		return false, nil
	}
	hash, err := s.hashFile(f.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return hash == f.ContentHash, nil
}

// Read reads an installed artifact without interpreting its content.
func (s *LocalStore) Read(_ context.Context, path string) ([]byte, error) {
	return s.FS.ReadFile(path)
}

// Remove deletes every installed artifact path from disk, ignoring not-found errors.
func (s *LocalStore) Remove(ctx context.Context, installed []artifactv1alpha1.InstalledArtifact) error {
	logger := log.FromContext(ctx)
	for _, a := range installed {
		if err := s.FS.Remove(a.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			logger.Error(err, "unable to remove artifact", "path", a.Path)
			return err
		}
		logger.Info("Artifact removed", "path", a.Path)
	}
	return nil
}

// ArtifactPath computes the on-disk path for an artifact from its kind's registration: the
// directory, the filename convention, and the sub-priority its medium loads at.
//
// Both ways of getting it wrong are errors: an unregistered kind has no directory to write into,
// and a medium the kind does not accept has no load order, so any path returned for either would
// be invented.
func ArtifactPath(dirs ArtifactDirs, name string, artifactPriority int32, medium Medium, kind Kind) (string, error) {
	info, err := InfoForKind(kind)
	if err != nil {
		return "", err
	}
	if !info.Accepts(medium) {
		return "", fmt.Errorf("artifact kind %q cannot be installed from medium %q", info.Kind, medium)
	}
	base, err := info.FileName(name, medium, artifactPriority)
	if err != nil {
		return "", err
	}
	return filepath.Clean(filepath.Join(info.Dir(dirs), base)), nil
}

// FindInstalled returns a File copy for the given medium, or nil.
func FindInstalled(artifacts []artifactv1alpha1.InstalledArtifact, medium Medium) *File {
	for _, a := range artifacts {
		if a.Medium == string(medium) {
			return &File{
				Path:        a.Path,
				Medium:      medium,
				Priority:    a.Priority,
				ContentHash: a.ContentHash,
				SpecHash:    a.SpecHash,
			}
		}
	}
	return nil
}

// SetInstalled upserts a File into the InstalledArtifacts slice (matched by Medium).
func SetInstalled(artifacts *[]artifactv1alpha1.InstalledArtifact, f File) {
	for i, a := range *artifacts {
		if a.Medium == string(f.Medium) {
			(*artifacts)[i] = artifactv1alpha1.InstalledArtifact{
				Path:        f.Path,
				Medium:      string(f.Medium),
				Priority:    f.Priority,
				ContentHash: f.ContentHash,
				SpecHash:    f.SpecHash,
			}
			return
		}
	}
	*artifacts = append(*artifacts, artifactv1alpha1.InstalledArtifact{
		Path:        f.Path,
		Medium:      string(f.Medium),
		Priority:    f.Priority,
		ContentHash: f.ContentHash,
		SpecHash:    f.SpecHash,
	})
}

// ClearInstalled removes the entry matching medium from the InstalledArtifacts slice.
func ClearInstalled(artifacts *[]artifactv1alpha1.InstalledArtifact, medium Medium) {
	s := *artifacts
	for i, a := range s {
		if a.Medium == string(medium) {
			s[i] = s[len(s)-1]
			*artifacts = s[:len(s)-1]
			return
		}
	}
}

// UpdateInstalledStatus applies the Store result to the InstalledArtifacts slice.
func UpdateInstalledStatus(artifacts *[]artifactv1alpha1.InstalledArtifact, action StoreAction, medium Medium, newFile *File) {
	switch action {
	case StoreActionAdded, StoreActionUpdated, StoreActionPriorityChanged:
		if newFile != nil {
			SetInstalled(artifacts, *newFile)
		}
	case StoreActionRemoved:
		ClearInstalled(artifacts, medium)
	case StoreActionNone, StoreActionUnchanged:
	}
}

// UpdateInstalledSpecHash sets SpecHash on the entry matching medium; no-op if not found.
// Used when StoreActionUnchanged is returned but the spec still changed, since the content
// hash alone doesn't capture that.
func UpdateInstalledSpecHash(artifacts *[]artifactv1alpha1.InstalledArtifact, medium Medium, specHash string) {
	for i, a := range *artifacts {
		if a.Medium == string(medium) {
			(*artifacts)[i].SpecHash = specHash
			return
		}
	}
}

// StagingPattern matches the files staged for the artifacts in dir: what will be an artifact is
// written to one of them, and renamed into place once it is complete. Falco loads every regular file
// in config.d, regardless of its extension, so they are in a subdirectory on the same filesystem,
// outside its directory scan, rather than in dir.
func StagingPattern(dir string) string {
	return filepath.Join(dir, ".tmp", "*.tmp")
}
