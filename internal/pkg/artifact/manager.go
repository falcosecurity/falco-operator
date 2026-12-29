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
	"errors"
	"fmt"
	"io"
	"runtime"

	"oras.land/oras-go/v2/registry/remote/auth"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifactcache"
	"github.com/falcosecurity/falco-operator/internal/pkg/oci/puller"
)

// Manager provides OCI registry operations for the aggregator (instance) controllers.
// It does NOT manage on-disk artifact state; that is handled by LocalStore on the sidecar side.
type Manager struct {
	client    client.Client
	namespace string
	ociPuller puller.Puller
}

// NewManager creates a new Manager.
func NewManager(cl client.Client, namespace string) *Manager {
	return &Manager{
		client:    cl,
		namespace: namespace,
		ociPuller: puller.NewOciPuller(nil),
	}
}

// ManagerOption is a function that configures a Manager.
type ManagerOption func(*Manager)

// WithOCIPuller sets the OCI puller (used in tests).
func WithOCIPuller(p puller.Puller) ManagerOption {
	return func(m *Manager) {
		m.ociPuller = p
	}
}

// NewManagerWithOptions creates a Manager with custom options (for testing).
func NewManagerWithOptions(cl client.Client, namespace string, opts ...ManagerOption) *Manager {
	m := NewManager(cl, namespace)
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// FetchConfig fetches the OCI artifact config layer for ociArtifact without downloading the binary.
// It returns the parsed ArtifactConfig (which contains plugin requirements) and the root manifest digest.
// Pass knownDigest to read an already resolved revision; an empty value resolves the spec's
// reference. Like EnsureBlob, a pinned fetch must return the requested root digest.
func (am *Manager) FetchConfig(ctx context.Context, ociArtifact *commonv1alpha1.OCIArtifact, knownDigest string) (*puller.ArtifactConfig, string, error) {
	creds, err := am.fetchOCICredentials(ctx, ociArtifact)
	if err != nil {
		return nil, "", err
	}
	ref := ResolveReference(ociArtifact)
	if knownDigest != "" {
		ref, err = pinReferenceToDigest(ref, knownDigest)
		if err != nil {
			return nil, "", fmt.Errorf("pin OCI reference: %w", err)
		}
	}
	config, digest, err := am.ociPuller.FetchConfig(ctx, ref, creds, ResolveRegistryOptions(ociArtifact))
	if err != nil {
		return nil, "", err
	}
	if knownDigest != "" && digest != knownDigest {
		return nil, "", fmt.Errorf("fetched OCI root digest %q does not match expected digest %q", digest, knownDigest)
	}
	return config, digest, nil
}

// FetchContent returns the file of the rulesfile artifact at digest, the root digest returned by
// FetchConfig. With a cache, the file is read from it, and pulled into it first when it is not
// there: EnsureBlob then finds it, and the artifact is pulled once. It is cached without a
// reference, so what the cache serves for the Rulesfile does not change before EnsureBlob says so.
func (am *Manager) FetchContent(ctx context.Context, ociArtifact *commonv1alpha1.OCIArtifact, digest string,
	cache *artifactcache.Cache) ([]byte, error) {
	pinnedRef, err := pinnedReference(ociArtifact, digest)
	if err != nil {
		return nil, err
	}
	pull := func(dst io.Writer) error {
		return am.pullFile(ctx, ociArtifact, pinnedRef, KindRulesfile, digest, "", "", nil, dst)
	}
	if cache == nil {
		var file bytes.Buffer
		if err := pull(&file); err != nil {
			return nil, err
		}
		return file.Bytes(), nil
	}
	perm, err := PermFor(KindRulesfile)
	if err != nil {
		return nil, err
	}
	blobPath := artifactcache.BlobPath(cache.Dir(), string(KindRulesfile), ResolveReference(ociArtifact), digest, "", "")
	return cache.Content(blobPath, perm, pull)
}

// pinnedReference returns the reference of ociArt at digest. The digest also becomes part of the
// path of a cached blob, so what is not a digest is refused here, before it can name a file outside
// the cache.
func pinnedReference(ociArt *commonv1alpha1.OCIArtifact, digest string) (string, error) {
	ref := ResolveReference(ociArt)
	pinnedRef, err := pinReferenceToDigest(ref, digest)
	if err != nil {
		return "", fmt.Errorf("pin OCI reference %q to %q: %w", ref, digest, err)
	}
	return pinnedRef, nil
}

// pullFile pulls the file of ociArt at pinnedRef, its reference at digest, into dst. The pull fails
// unless the artifact is the one at digest and of the type kind is installed from. creds are fetched
// when nil. For a platform-agnostic artifact goos and goarch are empty, and the pull uses the platform
// of the operator to satisfy the puller API.
func (am *Manager) pullFile(ctx context.Context, ociArt *commonv1alpha1.OCIArtifact, pinnedRef string, kind Kind,
	digest, goos, goarch string, creds auth.CredentialFunc, dst io.Writer) error {
	ref := ResolveReference(ociArt)
	if creds == nil {
		var err error
		if creds, err = am.fetchOCICredentials(ctx, ociArt); err != nil {
			return err
		}
	}
	if goos == "" || goarch == "" {
		goos, goarch = runtime.GOOS, runtime.GOARCH
	}

	log.FromContext(ctx).Info("Pulling OCI blob", "ref", pinnedRef, "os", goos, "arch", goarch)

	out := &failingWriter{Writer: dst}
	res, err := puller.PullFile(ctx, am.ociPuller, pinnedRef, goos, goarch, creds, ResolveRegistryOptions(ociArt), out)
	var extractErr *puller.ExtractError
	if err != nil && !errors.As(err, &extractErr) {
		return fmt.Errorf("pull %q (%s/%s): %w", pinnedRef, goos, goarch, err)
	}
	// What the artifact is comes before what is wrong with its layer.
	// Compare the root digest, not the selected platform manifest's digest.
	if res.RootDigest != digest {
		return fmt.Errorf("pulled OCI root digest %q does not match expected digest %q", res.RootDigest, digest)
	}
	if !isExpectedOCIArtifactType(kind, res.Type) {
		return fmt.Errorf("pulled OCI artifact of type %q cannot be installed as a %s", res.Type, kind)
	}
	if err != nil {
		// The layer may be fine: what it holds could not be written.
		if out.failed {
			return fmt.Errorf("write artifact from %q: %w", ref, err)
		}
		return fmt.Errorf("extract from OCI layer %q: %w", ref, err)
	}
	return nil
}

// EnsureBlob ensures the OCI binary for ociArt/platform is present in the blob cache.
// An existing blob (digest + platform match) is referenced before returning its path.
// Otherwise it is pulled, extracted, written and indexed for name through Cache.Ensure.
//
// Pass knownDigest when the caller already resolved the digest (e.g. from
// Status.ArtifactMeta.Digest set by fetchAndCacheArtifactMeta) to skip the
// redundant ResolveDigest registry call. Pass an empty string to resolve it here.
//
// For platform-specific artifacts (plugins) supply goos and goarch; for platform-agnostic
// artifacts (rulesfiles) pass empty strings: the cached blob has no platform suffix.
func (am *Manager) EnsureBlob(ctx context.Context, name string, ociArt *commonv1alpha1.OCIArtifact, kind Kind,
	goos, goarch string, cache *artifactcache.Cache, knownDigest string) (string, error) {
	logger := log.FromContext(ctx)

	var creds auth.CredentialFunc
	var err error

	ref := ResolveReference(ociArt)
	opts := ResolveRegistryOptions(ociArt)

	digest := knownDigest
	if digest == "" {
		creds, err = am.fetchOCICredentials(ctx, ociArt)
		if err != nil {
			return "", err
		}
		digest, err = am.ociPuller.ResolveDigest(ctx, ref, creds, opts)
		if err != nil {
			return "", fmt.Errorf("resolve digest for %q: %w", ref, err)
		}
	}
	pinnedRef, err := pinnedReference(ociArt, digest)
	if err != nil {
		return "", err
	}
	blobPath := artifactcache.BlobPath(cache.Dir(), string(kind), ref, digest, goos, goarch)

	platformKey := ""
	if goos != "" && goarch != "" {
		platformKey = goos + "-" + goarch
	}
	perm, err := PermFor(kind)
	if err != nil {
		return "", err
	}
	err = cache.Ensure(string(kind), am.namespace, name, platformKey, blobPath, perm, func(dst io.Writer) error {
		return am.pullFile(ctx, ociArt, pinnedRef, kind, digest, goos, goarch, creds, dst)
	})
	if err != nil {
		return "", err
	}

	logger.Info("OCI blob cached", "ref", ref, "digest", digest, "blob", blobPath)
	return blobPath, nil
}
