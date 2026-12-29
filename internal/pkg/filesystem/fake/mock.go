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

// Package fake provides a test double for filesystem.FileSystem.
package fake

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
)

var _ filesystem.FileSystem = (*MockFileSystem)(nil)

// MockFileSystem implements filesystem.FileSystem for testing. Its methods may be called from several
// goroutines; its fields are for the test to set before, and to read after, the code under test runs.
type MockFileSystem struct {
	mu           sync.Mutex
	Files        map[string][]byte
	StatErr      error
	ReadErr      error
	ReadErrFor   map[string]error
	MkdirErr     error
	WriteErr     error
	WriteErrFor  map[string]error
	RemoveErr    error
	RemoveErrFor map[string]error
	RenameErr    error
	RenameErrFor map[string]error
	WriteCalls   []writeCall
	RemoveCalls  []string
	tempFiles    int
}

type writeCall struct {
	name string
	data []byte
	perm fs.FileMode
}

// NewMockFileSystem creates a new mock filesystem.
func NewMockFileSystem() *MockFileSystem {
	return &MockFileSystem{
		Files: make(map[string][]byte),
	}
}

// Stat returns file info for the named file, or an error if it does not exist.
func (m *MockFileSystem) Stat(name string) (fs.FileInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.StatErr != nil {
		return nil, m.StatErr
	}
	if _, ok := m.Files[name]; !ok {
		return nil, fs.ErrNotExist
	}
	return nil, nil
}

// ReadFile reads and returns the contents of the named file.
func (m *MockFileSystem) ReadFile(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readFile(name)
}

func (m *MockFileSystem) readFile(name string) ([]byte, error) {
	if err := errFor(m.ReadErrFor, name); err != nil {
		return nil, err
	}
	if m.ReadErr != nil {
		return nil, m.ReadErr
	}
	data, ok := m.Files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return data, nil
}

// MkdirAll returns the configured error; mock writes do not require parent directories.
func (m *MockFileSystem) MkdirAll(_ string, _ fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.MkdirErr
}

// WriteFile puts data in the named file, for a test to prepare what is on disk. It is also how a
// file made by CreateTemp gets its content when it is closed.
func (m *MockFileSystem) WriteFile(name string, data []byte, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.WriteCalls = append(m.WriteCalls, writeCall{name: name, data: data, perm: perm})
	if err := errFor(m.WriteErrFor, name); err != nil {
		return err
	}
	if m.WriteErr != nil {
		return m.WriteErr
	}
	m.Files[name] = data
	return nil
}

// CreateTemp creates an empty file in dir and returns a writer whose content becomes that file, and
// one of WriteCalls, when it is closed. WriteErr fails the creation, every write and the close; an
// error of WriteErrFor fails every write and the close.
func (m *MockFileSystem) CreateTemp(dir, pattern string, perm fs.FileMode) (io.WriteCloser, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.WriteErr != nil {
		return nil, "", m.WriteErr
	}
	// A name that is not taken, as the real one picks: a file that is there is not written over.
	next := func() string {
		m.tempFiles++
		return filepath.Join(dir, strings.Replace(pattern, "*", strconv.Itoa(m.tempFiles), 1))
	}
	name := next()
	for _, taken := m.Files[name]; taken && strings.Contains(pattern, "*"); _, taken = m.Files[name] {
		name = next()
	}
	m.Files[name] = nil
	return &mockWriteCloser{fs: m, name: name, perm: perm}, name, nil
}

type mockWriteCloser struct {
	content bytes.Buffer
	fs      *MockFileSystem
	name    string
	perm    fs.FileMode
}

func (w *mockWriteCloser) Write(p []byte) (int, error) {
	if err := errFor(w.fs.WriteErrFor, w.name); err != nil {
		return 0, err
	}
	if w.fs.WriteErr != nil {
		return 0, w.fs.WriteErr
	}
	return w.content.Write(p)
}

func (w *mockWriteCloser) Close() error {
	return w.fs.WriteFile(w.name, bytes.Clone(w.content.Bytes()), w.perm)
}

// Remove deletes the named file from the mock filesystem.
func (m *MockFileSystem) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.RemoveCalls = append(m.RemoveCalls, name)
	if err := errFor(m.RemoveErrFor, name); err != nil {
		return err
	}
	if m.RemoveErr != nil {
		return m.RemoveErr
	}
	delete(m.Files, name)
	return nil
}

// Rename renames (moves) oldpath to newpath in the mock filesystem.
func (m *MockFileSystem) Rename(oldpath, newpath string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := errFor(m.RenameErrFor, oldpath); err != nil {
		return err
	}
	if m.RenameErr != nil {
		return m.RenameErr
	}
	if data, ok := m.Files[oldpath]; ok {
		m.Files[newpath] = data
		delete(m.Files, oldpath)
		return nil
	}
	return fs.ErrNotExist
}

// Open opens the named file for reading and returns an io.ReadCloser.
func (m *MockFileSystem) Open(name string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, err := m.readFile(name)
	if err != nil {
		return nil, err
	}
	return &mockReadCloser{data: data}, nil
}

// mockReadCloser implements io.ReadCloser for testing.
type mockReadCloser struct {
	data   []byte
	offset int
}

func (m *mockReadCloser) Read(p []byte) (n int, err error) {
	if m.offset >= len(m.data) {
		return 0, io.EOF
	}
	n = copy(p, m.data[m.offset:])
	m.offset += n
	return n, nil
}

func (m *mockReadCloser) Close() error {
	return nil
}

// Glob returns the names of all files in the mock filesystem matching pattern, restricted to
// the same directory as pattern (matching filepath.Glob semantics: "*" never crosses "/").
func (m *MockFileSystem) Glob(pattern string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var matches []string
	dir := filepath.Dir(pattern)
	for name := range m.Files {
		if filepath.Dir(name) != dir {
			continue
		}
		ok, err := filepath.Match(pattern, name)
		if err != nil {
			return nil, err
		}
		if ok {
			matches = append(matches, name)
		}
	}
	slices.Sort(matches)
	return matches, nil
}

// Exists checks if a file exists in the mock filesystem.
func (m *MockFileSystem) Exists(path string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.StatErr != nil && !errors.Is(m.StatErr, fs.ErrNotExist) {
		return false, m.StatErr
	}
	_, ok := m.Files[path]
	return ok, nil
}

// errFor returns the error configured for name, under its own name or under a pattern that matches
// it, as path/filepath.Match has it: the name of a file made by CreateTemp is not known beforehand.
// Of several patterns that match, the first in order wins.
func errFor(errs map[string]error, name string) error {
	if err, ok := errs[name]; ok {
		return err
	}
	for _, pattern := range slices.Sorted(maps.Keys(errs)) {
		if matched, _ := filepath.Match(pattern, name); matched {
			return errs[pattern]
		}
	}
	return nil
}
