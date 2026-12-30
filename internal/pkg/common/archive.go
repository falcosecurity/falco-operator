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

package common

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
)

// ExtractSingleFileFromTarGz reads a gzipped tar archive and writes its only
// regular file to dst. Directory entries are accepted as packaging metadata;
// links, unknown entry types, empty archives, and multi-file archives are rejected.
// What dst holds after an error must be discarded: the archive is only known to be
// acceptable once all of it has been read.
func ExtractSingleFileFromTarGz(ctx context.Context, dst io.Writer, gzipStream io.Reader) error {
	var found bool

	uncompressed, err := gzip.NewReader(gzipStream)
	if err != nil {
		return err
	}
	defer uncompressed.Close()

	tarReader := tar.NewReader(uncompressed)
	for {
		select {
		case <-ctx.Done():
			return errors.New("interrupted")
		default:
		}

		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			if !found {
				return fmt.Errorf("no regular file found in tar archive")
			}
			return nil
		}
		if err != nil {
			return err
		}

		skip, err := checkEntryName(header.Name)
		if err != nil {
			return err
		}
		if skip {
			continue
		}

		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
			if found {
				return fmt.Errorf("multiple regular files found in tar archive")
			}
			if _, err := io.Copy(dst, tarReader); err != nil { //nolint:gosec // an artifact has no size limit
				return err
			}
			found = true
		case tar.TypeLink:
			return fmt.Errorf("hard links are not allowed in OCI artifact tar archive")
		case tar.TypeSymlink:
			return fmt.Errorf("symbolic links are not allowed in OCI artifact tar archive")
		default:
			return fmt.Errorf("extractTarGz: uknown type: %b in %s", header.Typeflag, header.Name)
		}
	}
}

// checkEntryName refuses the name of an archive entry that points outside the archive. skip is true
// for an entry that names the archive itself, which is nothing to extract.
func checkEntryName(headerName string) (skip bool, err error) {
	if strings.Contains(headerName, "..") {
		return false, fmt.Errorf("not allowed relative path in tar archive")
	}
	clean := filepath.Clean(headerName) // "." for an empty name too
	if clean == "." {
		return true, nil
	}
	if filepath.IsAbs(clean) {
		return false, fmt.Errorf("absolute path %q is not allowed in tar archive", headerName)
	}
	return false, nil
}
