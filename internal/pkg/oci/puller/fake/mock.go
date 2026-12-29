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

// Package fake provides a test double for puller.Puller.
package fake

import (
	"context"
	"io"
	"strings"

	"oras.land/oras-go/v2/registry/remote/auth"

	"github.com/falcosecurity/falco-operator/internal/pkg/oci/puller"
	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

var _ puller.Puller = (*MockOCIPuller)(nil)

// MockOCIPuller implements puller.Puller for testing.
type MockOCIPuller struct {
	// Result is returned on a successful pull. When it is nil, Pull serves a rulesfile holding
	// RulesContent, at the digest the reference is pinned to.
	Result *puller.RegistryResult
	// RulesContent is the file of the rulesfile Pull serves when Result is nil.
	RulesContent []byte
	// PullErr is returned instead of pulling when set.
	PullErr error
	// AllowNilResult makes Pull return (nil, nil) when Result is nil.
	AllowNilResult bool
	// LayerContent is the raw layer payload (typically a tar.gz archive) copied to the
	// destination writer when PullErr is nil. If nil, the payload is empty.
	LayerContent []byte
	PullCalls    []PullCall

	// ConfigResult is returned by FetchConfig when FetchConfigErr is nil.
	ConfigResult *puller.ArtifactConfig
	// ConfigDigest is the digest string returned by FetchConfig.
	ConfigDigest string
	// FetchConfigErr is returned by FetchConfig when set.
	FetchConfigErr   error
	FetchConfigCalls []string

	// ResolveDigestResult is the digest string returned by ResolveDigest.
	ResolveDigestResult string
	// ResolveDigestErr is returned by ResolveDigest when set.
	ResolveDigestErr   error
	ResolveDigestCalls []string
}

// PullCall records the arguments of a Pull invocation.
type PullCall struct {
	Ref   string
	OS    string
	Arch  string
	Creds auth.CredentialFunc
	Opts  *puller.RegistryOptions
}

// FetchConfig records the call and returns the preset config result.
func (m *MockOCIPuller) FetchConfig(_ context.Context, ref string, _ auth.CredentialFunc, _ *puller.RegistryOptions) (*puller.ArtifactConfig, string, error) {
	m.FetchConfigCalls = append(m.FetchConfigCalls, ref)
	if m.FetchConfigErr != nil {
		return nil, "", m.FetchConfigErr
	}
	return m.ConfigResult, m.ConfigDigest, nil
}

// ResolveDigest records the call and returns the preset digest result.
func (m *MockOCIPuller) ResolveDigest(_ context.Context, ref string, _ auth.CredentialFunc, _ *puller.RegistryOptions) (string, error) {
	m.ResolveDigestCalls = append(m.ResolveDigestCalls, ref)
	if m.ResolveDigestErr != nil {
		return "", m.ResolveDigestErr
	}
	return m.ResolveDigestResult, nil
}

// PulledRefs returns the reference of every Pull, in order.
func (m *MockOCIPuller) PulledRefs() []string {
	refs := make([]string, 0, len(m.PullCalls))
	for _, call := range m.PullCalls {
		refs = append(refs, call.Ref)
	}
	return refs
}

// Pull records the call, writes LayerContent to dst and returns Result, or serves a rulesfile when
// Result is nil.
func (m *MockOCIPuller) Pull(ctx context.Context, ref, os, arch string, creds auth.CredentialFunc, opts *puller.RegistryOptions, dst io.Writer) (*puller.RegistryResult, error) {
	m.PullCalls = append(m.PullCalls, PullCall{Ref: ref, OS: os, Arch: arch, Creds: creds, Opts: opts})
	if m.PullErr != nil {
		return nil, m.PullErr
	}
	if m.Result == nil {
		if m.AllowNilResult {
			return nil, nil
		}
		_, digest, _ := strings.Cut(ref, "@")
		layer := testio.TarGz(testio.TarEntry{Name: "rules.yaml", Body: string(m.RulesContent)})
		if _, err := dst.Write(layer); err != nil {
			return nil, err
		}
		return &puller.RegistryResult{RootDigest: digest, Type: puller.Rulesfile}, nil
	}
	if _, err := dst.Write(m.LayerContent); err != nil {
		return nil, err
	}
	return m.Result, nil
}
