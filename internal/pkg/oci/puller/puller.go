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

package puller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"

	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"

	"github.com/falcosecurity/falco-operator/internal/pkg/common"
	"github.com/falcosecurity/falco-operator/internal/pkg/oci/client"
)

// Puller defines the interface for pulling OCI artifacts.
type Puller interface {
	Pull(ctx context.Context, ref, os, arch string, creds auth.CredentialFunc, opts *RegistryOptions, dst io.Writer) (*RegistryResult, error)
	// FetchConfig retrieves only the OCI config layer for the given reference without downloading the artifact
	// binary. It returns the parsed ArtifactConfig and the resolved root digest (suitable as a cache key).
	FetchConfig(ctx context.Context, ref string, creds auth.CredentialFunc, opts *RegistryOptions) (*ArtifactConfig, string, error)
	// ResolveDigest resolves the current OCI manifest digest for ref without downloading any content.
	// It is a cheap HEAD-equivalent call suitable for cache validation.
	ResolveDigest(ctx context.Context, ref string, creds auth.CredentialFunc, opts *RegistryOptions) (string, error)
}

// OciPuller implements the Puller interface for OCI artifacts.
// It holds optional default RegistryOptions that are used when no
// per-pull options are provided.
type OciPuller struct {
	defaults *RegistryOptions
}

// NewOciPuller creates a new puller with optional default registry options.
// Pass nil to use system defaults (HTTPS, system CAs).
func NewOciPuller(defaults *RegistryOptions) *OciPuller {
	return &OciPuller{defaults: defaults}
}

// insecureTransport is the transport shared by every registry client that skips TLS
// verification. It is built once so that connections are pooled across pulls instead of
// being left behind by a new transport on every request.
var insecureTransport = sync.OnceValue(newInsecureTransport)

// newInsecureTransport returns a retrying transport that skips TLS verification. It clones
// http.DefaultTransport so proxy environment variables, dial and TLS handshake timeouts,
// idle connection limits and HTTP/2 keep working.
func newInsecureTransport() http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user-configured
	return retry.NewTransport(transport)
}

// newRepository returns a repository client for ref configured with creds and the registry
// options. When opts is non-nil it overrides the puller defaults entirely. A missing tag
// defaults to DefaultTag.
func (p *OciPuller) newRepository(ref string, creds auth.CredentialFunc, opts *RegistryOptions) (*remote.Repository, error) {
	options := p.defaults
	if opts != nil {
		options = opts
	}

	repo, err := remote.NewRepository(ref)
	if err != nil {
		return nil, err
	}

	clientOpts := []client.Option{client.WithCredentialFunc(creds)}
	if options != nil {
		if options.InsecureSkipVerify {
			clientOpts = append(clientOpts, client.WithTransport(insecureTransport()))
		}
		repo.PlainHTTP = options.PlainHTTP
	}
	repo.Client = client.NewClient(clientOpts...)

	if repo.Reference.Reference == "" {
		repo.Reference.Reference = DefaultTag
	}
	return repo, nil
}

// Pull resolves ref to its artifact layer and streams the compressed layer payload into dst, without
// holding it in memory. The payload is verified against its digest as it is written, so what dst holds
// is only valid when Pull returns no error.
//
// Ref format follows: REGISTRY/REPO[:TAG|@DIGEST]. Ex. localhost:5000/hello:latest.
// When opts is non-nil it overrides the puller defaults entirely.
func (p *OciPuller) Pull(ctx context.Context, ref, os, arch string, creds auth.CredentialFunc, opts *RegistryOptions, dst io.Writer) (*RegistryResult, error) {
	if dst == nil {
		return nil, fmt.Errorf("nil destination writer")
	}

	repo, err := p.newRepository(ref, creds, opts)
	if err != nil {
		return nil, fmt.Errorf("unable to create new repository with ref %s: %w", ref, err)
	}

	refDesc, err := repo.Resolve(ctx, repo.Reference.Reference)
	if err != nil {
		return nil, err
	}

	desc := refDesc
	if refDesc.MediaType == v1.MediaTypeImageIndex {
		desc, err = oras.Resolve(ctx, repo, refDesc.Digest.String(), oras.ResolveOptions{
			TargetPlatform: &v1.Platform{OS: os, Architecture: arch},
		})
		if err != nil {
			return nil, fmt.Errorf("unable to select platform %s/%s of artifact %s: %w", os, arch, ref, err)
		}
	}

	manifest, err := manifestFromDesc(ctx, repo, &desc)
	if err != nil {
		return nil, err
	}

	layerDesc := manifest.Layers[0]
	var artifactType ArtifactType
	switch layerDesc.MediaType {
	case FalcoPluginLayerMediaType:
		artifactType = Plugin
	case FalcoRulesfileLayerMediaType:
		artifactType = Rulesfile
	case FalcoAssetLayerMediaType:
		artifactType = Asset
	default:
		return nil, fmt.Errorf("unknown media type: %q", layerDesc.MediaType)
	}

	layerReader, err := repo.Fetch(ctx, layerDesc)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch layer for %s: %w", ref, err)
	}
	if err := copyVerified(dst, layerReader, &layerDesc); err != nil {
		return nil, fmt.Errorf("unable to read layer for %s: %w", ref, err)
	}

	return &RegistryResult{
		RootDigest: string(refDesc.Digest),
		Digest:     string(desc.Digest),
		Type:       artifactType,
		Filename:   layerDesc.Annotations[v1.AnnotationTitle],
	}, nil
}

func manifestFromDesc(ctx context.Context, target descriptorFetcher, desc *v1.Descriptor) (*v1.Manifest, error) {
	descBytes, err := fetchBytes(ctx, target, desc)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch descriptor with digest %q: %w", desc.Digest, err)
	}

	var manifest v1.Manifest
	if err := json.Unmarshal(descBytes, &manifest); err != nil {
		return nil, fmt.Errorf("unable to unmarshal manifest: %w", err)
	}
	if len(manifest.Layers) < 1 {
		return nil, fmt.Errorf("no layers in manifest")
	}

	return &manifest, nil
}

func readAndClose(reader io.ReadCloser, desc *v1.Descriptor) ([]byte, error) {
	data, readErr := content.ReadAll(reader, *desc)
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}

// copyVerified copies the content desc describes from reader to dst, and fails unless its size and digest match.
func copyVerified(dst io.Writer, reader io.ReadCloser, desc *v1.Descriptor) error {
	defer reader.Close()
	verified := content.NewVerifyReader(reader, *desc)
	if _, err := io.Copy(dst, verified); err != nil {
		return err
	}
	return verified.Verify()
}

// FetchConfig retrieves only the OCI config layer (manifest.Config) for ref without
// downloading the artifact binary layers. It returns the parsed ArtifactConfig and
// the root manifest digest, which callers may use as a stable cache key.
func (p *OciPuller) FetchConfig(ctx context.Context, ref string, creds auth.CredentialFunc, opts *RegistryOptions) (*ArtifactConfig, string, error) {
	repo, err := p.newRepository(ref, creds, opts)
	if err != nil {
		return nil, "", fmt.Errorf("unable to create repository for %q: %w", ref, err)
	}

	rootDesc, err := repo.Resolve(ctx, repo.Reference.Reference)
	if err != nil {
		return nil, "", fmt.Errorf("unable to resolve %q: %w", ref, err)
	}

	configDesc, err := resolveConfigDescriptor(ctx, repo, ref, &rootDesc)
	if err != nil {
		return nil, "", err
	}

	configBytes, err := fetchBytes(ctx, repo, configDesc)
	if err != nil {
		return nil, "", fmt.Errorf("unable to fetch config for %q: %w", ref, err)
	}
	var config ArtifactConfig
	if err := json.Unmarshal(configBytes, &config); err != nil {
		return nil, "", fmt.Errorf("unable to parse config for %q: %w", ref, err)
	}

	return &config, string(rootDesc.Digest), nil
}

// resolveConfigDescriptor returns the config descriptor of a direct manifest. Falco plugin
// indexes produced by falcoctl use one shared ArtifactConfig for every platform, so for an
// index the first concrete platform manifest is sufficient. Descriptors without a platform or
// with an unknown platform are ignored because OCI indexes may also contain auxiliary entries
// such as attestations.
func resolveConfigDescriptor(ctx context.Context, target descriptorFetcher, ref string, rootDesc *v1.Descriptor) (*v1.Descriptor, error) {
	manifestDesc := rootDesc
	if rootDesc.MediaType == v1.MediaTypeImageIndex {
		indexBytes, err := fetchBytes(ctx, target, rootDesc)
		if err != nil {
			return nil, fmt.Errorf("unable to fetch image index for %q: %w", ref, err)
		}
		var index v1.Index
		if err := json.Unmarshal(indexBytes, &index); err != nil {
			return nil, fmt.Errorf("unable to parse image index for %q: %w", ref, err)
		}
		manifestDesc = nil
		for i := range index.Manifests {
			if hasConcretePlatform(index.Manifests[i].Platform) {
				manifestDesc = &index.Manifests[i]
				break
			}
		}
		if manifestDesc == nil {
			return nil, fmt.Errorf("image index for %q has no platform manifests", ref)
		}
	}

	return fetchManifestConfigDescriptor(ctx, target, ref, manifestDesc)
}

func hasConcretePlatform(platform *v1.Platform) bool {
	const unknown = "unknown"

	return platform != nil &&
		platform.OS != "" && platform.OS != unknown &&
		platform.Architecture != "" && platform.Architecture != unknown
}

func fetchManifestConfigDescriptor(ctx context.Context, target descriptorFetcher, ref string, manifestDesc *v1.Descriptor) (*v1.Descriptor, error) {
	manifestBytes, err := fetchBytes(ctx, target, manifestDesc)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch manifest %q for %q: %w", manifestDesc.Digest, ref, err)
	}
	var manifest v1.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("unable to parse manifest %q for %q: %w", manifestDesc.Digest, ref, err)
	}
	if manifest.Config.Digest == "" {
		return nil, fmt.Errorf("manifest %q for %q has no config descriptor", manifestDesc.Digest, ref)
	}
	return &manifest.Config, nil
}

// ResolveDigest resolves the current OCI manifest digest for ref without downloading any content.
func (p *OciPuller) ResolveDigest(ctx context.Context, ref string, creds auth.CredentialFunc, opts *RegistryOptions) (string, error) {
	repo, err := p.newRepository(ref, creds, opts)
	if err != nil {
		return "", fmt.Errorf("unable to create repository for %q: %w", ref, err)
	}

	desc, err := repo.Resolve(ctx, repo.Reference.Reference)
	if err != nil {
		return "", fmt.Errorf("unable to resolve %q: %w", ref, err)
	}

	return string(desc.Digest), nil
}

// ExtractError is the error of PullFile for a layer that was pulled but cannot be extracted.
type ExtractError struct{ Err error }

func (e *ExtractError) Error() string { return e.Err.Error() }
func (e *ExtractError) Unwrap() error { return e.Err }

// PullFile pulls the artifact layer of ref with p and writes the one file it holds to dst. The layer
// is a tar.gz archive, extracted as it arrives: it is held neither in memory nor on disk. What dst
// holds is only valid when PullFile returns no error, since the layer is known to be the one asked
// for, and the archive to be acceptable, only once all of it has been read. An *ExtractError, for a
// layer that was pulled but whose file could not be extracted or written, comes with the result.
func PullFile(ctx context.Context, p Puller, ref, os, arch string, creds auth.CredentialFunc, opts *RegistryOptions, dst io.Writer) (*RegistryResult, error) {
	layer, pulled := io.Pipe()
	extracted := make(chan error, 1)
	go func() { extracted <- extractLayer(ctx, dst, layer) }()

	result, err := p.Pull(ctx, ref, os, arch, creds, opts, pulled)
	_ = pulled.CloseWithError(err) // always nil
	extractErr := <-extracted
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, fmt.Errorf("puller returned nil result for %q", ref)
	}
	if extractErr != nil {
		// With the result: what the artifact is matters more than what is wrong with its layer.
		return result, &ExtractError{Err: extractErr}
	}
	return result, nil
}

// extractLayer writes the one file of layer to dst, and reads layer to its end whatever it holds:
// the pull that writes it must reach the end to tell whether the layer is the one asked for, which
// matters more than what is wrong with its content.
func extractLayer(ctx context.Context, dst io.Writer, layer io.Reader) error {
	err := common.ExtractSingleFileFromTarGz(ctx, dst, layer)
	_, _ = io.Copy(io.Discard, layer)
	return err
}

type descriptorFetcher interface {
	Fetch(context.Context, v1.Descriptor) (io.ReadCloser, error)
}

// maxMetadataBytes is the largest manifest, index or config held in memory, which is what ORAS allows
// one when it copies an artifact.
const maxMetadataBytes = 4 << 20

// fetchBytes fetches the content of desc from target and returns it as a byte slice. It is for
// metadata only: a layer is streamed, by Pull.
func fetchBytes(ctx context.Context, target descriptorFetcher, desc *v1.Descriptor) ([]byte, error) {
	if desc.Size > maxMetadataBytes {
		return nil, fmt.Errorf("descriptor %q is %d bytes, more than the %d allowed for metadata", desc.Digest, desc.Size, maxMetadataBytes)
	}
	r, err := target.Fetch(ctx, *desc)
	if err != nil {
		return nil, err
	}
	return readAndClose(r, desc)
}
