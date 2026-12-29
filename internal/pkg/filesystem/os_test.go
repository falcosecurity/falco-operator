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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

func TestOS_Glob_MatchesOnlyPatternInSameDirectory(t *testing.T) {
	dir := t.TempDir()

	matching := filepath.Join(dir, "50-01-my-rules-oci.yaml")
	require.NoError(t, os.WriteFile(matching, []byte("x"), 0o644))

	nonMatching := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(nonMatching, []byte("x"), 0o644))

	sub := filepath.Join(dir, "sub")
	require.NoError(t, os.Mkdir(sub, 0o755))
	inSub := filepath.Join(sub, "50-02-nested-oci.yaml")
	require.NoError(t, os.WriteFile(inSub, []byte("x"), 0o644))

	fsys := NewOSFileSystem()
	matches, err := fsys.Glob(filepath.Join(dir, "*.yaml"))
	require.NoError(t, err)
	require.Equal(t, []string{matching}, matches)
}

// A file is created as os.WriteFile creates one: with the mode asked for, less the umask.
func TestOS_CreateTemp(t *testing.T) {
	testio.Umask(t, 0o027)
	dir := t.TempDir()

	file, path, err := OS{}.CreateTemp(dir, "download.*.tmp", 0o755)
	require.NoError(t, err)
	_, err = file.Write([]byte("plugin"))
	require.NoError(t, err)
	require.NoError(t, file.Close())
	_, other, err := OS{}.CreateTemp(dir, "download.*.tmp", 0o755)
	require.NoError(t, err)

	assert.NotEqual(t, path, other)
	matched, err := filepath.Match(filepath.Join(dir, "download.*.tmp"), path)
	require.NoError(t, err)
	assert.True(t, matched)
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm())
	assert.EqualValues(t, 6, info.Size())
}

// The name of the file differs at every call. An error that names it would read differently every
// time it is reported.
func TestOS_CreateTempErrorsNameThePattern(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")

	_, _, err := OS{}.CreateTemp(missing, "*.tmp", 0o644)

	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.Equal(t, "open "+filepath.Join(missing, "*.tmp")+": no such file or directory", err.Error())

	file, _, err := OS{}.CreateTemp(dir, "*.tmp", 0o644)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	_, err = file.Write([]byte("late"))
	assert.Equal(t, "write "+filepath.Join(dir, "*.tmp")+": file already closed", err.Error())
	assert.Equal(t, "close "+filepath.Join(dir, "*.tmp")+": file already closed", file.Close().Error())

	// An error that names no file is reported as it is.
	_, err = tempFile{}.Write(nil)
	require.ErrorIs(t, err, os.ErrInvalid)
}

func TestWithoutPaths(t *testing.T) {
	dir := t.TempDir()
	err := os.Rename(filepath.Join(dir, "missing"), filepath.Join(dir, "there"))

	assert.Equal(t, "no such file or directory", WithoutPaths(err).Error())
	require.ErrorIs(t, WithoutPaths(err), fs.ErrNotExist)
	assert.Equal(t, io.EOF, WithoutPaths(io.EOF))
}
