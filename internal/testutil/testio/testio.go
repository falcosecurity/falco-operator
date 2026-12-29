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

// Package testio provides the archives and the failing writers that tests of artifact handling share.
// It imports nothing of the operator, so any package can use it in its tests.
package testio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"runtime"
)

// ErrFull is the error of FullWriter.
var ErrFull = errors.New("no space left on device")

// FullWriter is a destination that takes nothing.
type FullWriter struct{}

func (FullWriter) Write([]byte) (int, error) { return 0, ErrFull }

// TarEntry is an entry of an archive. It is a regular file unless Type says otherwise.
type TarEntry struct {
	Name     string
	Type     byte
	Body     string
	Linkname string
}

// TarGz returns a gzipped tar archive of entries. It panics on an entry that tar refuses.
func TarGz(entries ...TarEntry) []byte {
	var archive bytes.Buffer
	gzipWriter := gzip.NewWriter(&archive)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.Name, Typeflag: entry.Type, Mode: 0o644, Linkname: entry.Linkname}
		if header.Typeflag == 0 {
			header.Typeflag = tar.TypeReg
		}
		if header.Typeflag == tar.TypeReg {
			header.Size = int64(len(entry.Body))
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			panic(err)
		}
		if header.Typeflag == tar.TypeReg {
			if _, err := tarWriter.Write([]byte(entry.Body)); err != nil {
				panic(err)
			}
		}
	}
	if err := errors.Join(tarWriter.Close(), gzipWriter.Close()); err != nil {
		panic(err)
	}
	return archive.Bytes()
}

// AllocatedBy returns how many bytes f allocates in total, whether or not they are freed meanwhile.
// It counts what the whole process allocates, so a test that uses it must not run in parallel.
func AllocatedBy(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}
