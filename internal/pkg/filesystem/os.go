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

package filesystem

import (
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// OS implements FileSystem using the real os package.
type OS struct{}

// NewOSFileSystem creates a new OS filesystem.
func NewOSFileSystem() *OS {
	return &OS{}
}

// Stat returns file info for the given path.
func (OS) Stat(name string) (fs.FileInfo, error) {
	return os.Stat(name)
}

// ReadFile reads the file at the given path.
func (OS) ReadFile(name string) ([]byte, error) {
	return os.ReadFile(name) //nolint:gosec // This is intentional - the filesystem abstraction needs to accept variable paths
}

// MkdirAll creates a directory and any missing parents.
func (OS) MkdirAll(path string, perm fs.FileMode) error {
	return os.MkdirAll(path, perm)
}

// CreateTemp creates a new file in dir, named after pattern, for writing. Like os.WriteFile, and unlike
// os.CreateTemp, it gives the file perm less the umask.
//
// The errors of the file name the pattern and not the file. The name differs at every call, and an
// error that is reported in a status must read the same every time its cause is the same.
func (OS) CreateTemp(dir, pattern string, perm fs.FileMode) (io.WriteCloser, string, error) {
	prefix, suffix, _ := strings.Cut(pattern, "*")
	for {
		name := filepath.Join(dir, prefix+strconv.FormatUint(rand.Uint64(), 36)+suffix) //nolint:gosec // the name must be free, not secret
		file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)         //nolint:gosec // dir is one of the operator's own directories
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		temp := tempFile{file: file, pattern: filepath.Join(dir, pattern)}
		if err != nil {
			return nil, "", temp.named(err)
		}
		return temp, name, nil
	}
}

// tempFile is a file of CreateTemp.
type tempFile struct {
	file    *os.File
	pattern string
}

func (t tempFile) Write(p []byte) (int, error) {
	n, err := t.file.Write(p)
	return n, t.named(err)
}

func (t tempFile) Close() error { return t.named(t.file.Close()) }

// named returns err with the pattern in place of the name of the file.
func (t tempFile) named(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return &fs.PathError{Op: pathErr.Op, Path: t.pattern, Err: pathErr.Err}
	}
	return err
}

// WithoutPaths returns the cause of an error of Rename, without the two paths the error names.
func WithoutPaths(err error) error {
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return linkErr.Err
	}
	return err
}

// Remove removes the file at the given path.
func (OS) Remove(name string) error {
	return os.Remove(name)
}

// Rename renames (moves) oldpath to newpath.
func (OS) Rename(oldpath, newpath string) error {
	return os.Rename(oldpath, newpath)
}

// Open opens the file at the given path.
func (OS) Open(name string) (io.ReadCloser, error) {
	return os.Open(name) //nolint:gosec // This is intentional - the filesystem abstraction needs to accept variable paths
}

// Glob returns the names of all files matching pattern, per filepath.Glob.
func (OS) Glob(pattern string) ([]string, error) {
	return filepath.Glob(pattern)
}

// Exists checks if the file exists.
func (OS) Exists(path string) (bool, error) {
	if _, err := os.Stat(path); err != nil && !os.IsNotExist(err) {
		return false, err
	} else if os.IsNotExist(err) {
		return false, nil
	}
	return true, nil
}
