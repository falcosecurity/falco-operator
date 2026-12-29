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
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/opencontainers/image-spec/specs-go"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	orascontent "oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/errcode"
	"oras.land/oras-go/v2/registry/remote/retry"

	"github.com/falcosecurity/falco-operator/internal/testutil/testio"
)

type memoryDescriptorFetcher map[string][]byte

//nolint:gocritic // descriptorFetcher mirrors ORAS's Fetcher interface, which passes descriptors by value.
func (f memoryDescriptorFetcher) Fetch(_ context.Context, desc v1.Descriptor) (io.ReadCloser, error) {
	content, ok := f[desc.Digest.String()]
	if !ok {
		return nil, fmt.Errorf("descriptor %q not found", desc.Digest)
	}
	return io.NopCloser(bytes.NewReader(content)), nil
}

func (f memoryDescriptorFetcher) addJSON(t *testing.T, mediaType string, value any) v1.Descriptor {
	t.Helper()
	content, err := json.Marshal(value)
	require.NoError(t, err)
	desc := descriptorForContent(mediaType, content)
	f[desc.Digest.String()] = content
	return desc
}

func descriptorForContent(mediaType string, content []byte) v1.Descriptor {
	return orascontent.NewDescriptorFromBytes(mediaType, content)
}

func TestResolveConfigDescriptor_DirectManifest(t *testing.T) {
	fetcher := memoryDescriptorFetcher{}
	configDesc := descriptorForContent(FalcoPluginConfigMediaType, []byte(`{"name":"plugin"}`))
	rootDesc := fetcher.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{Config: configDesc})

	got, err := resolveConfigDescriptor(context.Background(), fetcher, "registry.example/plugin:1", &rootDesc)

	require.NoError(t, err)
	assert.Equal(t, configDesc, *got)
}

func TestResolveConfigDescriptor_IndexUsesFirstPlatformManifest(t *testing.T) {
	fetcher := memoryDescriptorFetcher{}
	configDesc := descriptorForContent(FalcoPluginConfigMediaType, []byte(`{"name":"plugin"}`))
	arm64 := fetcher.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{Config: configDesc})
	arm64.Platform = &v1.Platform{OS: "linux", Architecture: "arm64"}
	amd64 := descriptorForContent(v1.MediaTypeImageManifest, []byte("not fetched"))
	amd64.Platform = &v1.Platform{OS: "linux", Architecture: "amd64"}
	auxiliary := descriptorForContent(v1.MediaTypeImageManifest, []byte("not fetched"))
	unknownPlatform := descriptorForContent(v1.MediaTypeImageManifest, []byte("also not fetched"))
	unknownPlatform.Platform = &v1.Platform{OS: "unknown", Architecture: "unknown"}
	rootDesc := fetcher.addJSON(t, v1.MediaTypeImageIndex, v1.Index{
		Manifests: []v1.Descriptor{auxiliary, unknownPlatform, arm64, amd64},
	})

	got, err := resolveConfigDescriptor(context.Background(), fetcher, "registry.example/plugin:1", &rootDesc)

	require.NoError(t, err)
	assert.Equal(t, configDesc, *got)
}

func TestResolveConfigDescriptor_IndexRequiresPlatformManifest(t *testing.T) {
	fetcher := memoryDescriptorFetcher{}
	rootDesc := fetcher.addJSON(t, v1.MediaTypeImageIndex, v1.Index{
		Manifests: []v1.Descriptor{descriptorForContent(v1.MediaTypeImageManifest, []byte("auxiliary"))},
	})

	_, err := resolveConfigDescriptor(context.Background(), fetcher, "registry.example/plugin:1", &rootDesc)

	require.EqualError(t, err, `image index for "registry.example/plugin:1" has no platform manifests`)
}

// tamperedRegistry serves what handler serves, after alter has changed what it wants of each response.
func tamperedRegistry(t *testing.T, handler http.Handler, alter func(r *http.Request, response *httptest.ResponseRecorder)) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r)
		alter(r, response)
		maps.Copy(w.Header(), response.Header())
		w.WriteHeader(response.Code)
		_, _ = w.Write(response.Body.Bytes())
	}))
	t.Cleanup(server.Close)
	return server
}

// serveBlobs serves blobs by digest, as a registry does. index, when set, is the digest of the blob
// that is an image index, which the tag "latest" points to; every other blob is served as a manifest.
func serveBlobs(t *testing.T, blobs memoryDescriptorFetcher, index string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		digest := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if digest == "latest" {
			digest = index
		}
		body, ok := blobs[digest]
		if !ok {
			http.NotFound(w, r)
			return
		}
		mediaType := v1.MediaTypeImageManifest
		if digest == index {
			mediaType = v1.MediaTypeImageIndex
		}
		w.Header().Set("Content-Type", mediaType)
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
		w.Header().Set("Docker-Content-Digest", digest)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func TestFetchConfig_RejectsContentDigestMismatch(t *testing.T) {
	for _, tc := range []struct {
		name        string
		original    string
		replacement string
	}{
		{name: "altered version", original: "1.0.0", replacement: "9.0.0"},
		{name: "altered name", original: "test-rules", replacement: "fake-rules"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler, digest := testRegistryHandler(t)
			var alterContent atomic.Bool
			alterContent.Store(true)
			server := tamperedRegistry(t, handler, func(r *http.Request, response *httptest.ResponseRecorder) {
				if alterContent.Load() && r.Method == http.MethodGet && response.Header().Get("Content-Type") == FalcoRulesfileConfigMediaType {
					response.Body = bytes.NewBuffer(bytes.ReplaceAll(response.Body.Bytes(), []byte(tc.original), []byte(tc.replacement)))
				}
			})
			ref := strings.TrimPrefix(server.URL, "http://") + "/test/rules@" + digest
			puller := NewOciPuller(nil)
			options := &RegistryOptions{PlainHTTP: true}
			config, resolved, err := puller.FetchConfig(t.Context(), ref, nil, options)
			require.ErrorIs(t, err, orascontent.ErrMismatchedDigest)
			assert.Nil(t, config)
			assert.Empty(t, resolved)

			alterContent.Store(false)
			config, resolved, err = puller.FetchConfig(t.Context(), ref, nil, options)
			require.NoError(t, err)
			assert.Equal(t, "1.0.0", config.Version)
			assert.Equal(t, digest, resolved)
		})
	}
}

func TestPull_RejectsLayerDigestMismatch(t *testing.T) {
	handler, digest := testRegistryHandler(t)
	server := tamperedRegistry(t, handler, func(r *http.Request, response *httptest.ResponseRecorder) {
		if r.Method == http.MethodGet && response.Header().Get("Content-Type") == FalcoRulesfileLayerMediaType {
			body := response.Body.Bytes()
			body[len(body)-1] ^= 0xff
		}
	})
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/rules@" + digest

	result, err := NewOciPuller(nil).Pull(t.Context(), ref, "linux", "amd64", nil, &RegistryOptions{PlainHTTP: true}, io.Discard)

	require.ErrorIs(t, err, orascontent.ErrMismatchedDigest)
	require.ErrorContains(t, err, "unable to read layer for "+ref)
	assert.Nil(t, result)
}

func TestManifestFromDesc_RejectsManifestWithoutLayers(t *testing.T) {
	blobs := memoryDescriptorFetcher{}
	desc := blobs.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: v1.MediaTypeImageManifest,
	})

	_, err := manifestFromDesc(t.Context(), blobs, &desc)

	require.ErrorContains(t, err, "no layers in manifest")
}

func TestPull_SelectsPlatformOfIndex(t *testing.T) {
	blobs := memoryDescriptorFetcher{}
	add := func(mediaType string, body []byte) v1.Descriptor {
		desc := descriptorForContent(mediaType, body)
		blobs[desc.Digest.String()] = body
		return desc
	}
	arches := []string{"amd64", "arm64"}
	manifests := make([]v1.Descriptor, 0, len(arches))
	for _, arch := range arches {
		manifest := blobs.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{
			Versioned: specs.Versioned{SchemaVersion: 2},
			MediaType: v1.MediaTypeImageManifest,
			Config:    add(FalcoPluginConfigMediaType, []byte(`{"name":"`+arch+`"}`)),
			Layers:    []v1.Descriptor{add(FalcoPluginLayerMediaType, []byte("plugin for "+arch))},
		})
		manifest.Platform = &v1.Platform{OS: "linux", Architecture: arch}
		manifests = append(manifests, manifest)
	}
	root := blobs.addJSON(t, v1.MediaTypeImageIndex, v1.Index{
		Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: v1.MediaTypeImageIndex, Manifests: manifests,
	})
	server := serveBlobs(t, blobs, root.Digest.String())
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/plugin:latest"
	options := &RegistryOptions{PlainHTTP: true}

	var layer bytes.Buffer
	result, err := NewOciPuller(nil).Pull(t.Context(), ref, "linux", "arm64", nil, options, &layer)
	require.NoError(t, err)
	assert.Equal(t, "plugin for arm64", layer.String())
	assert.Equal(t, root.Digest.String(), result.RootDigest)
	assert.Equal(t, manifests[1].Digest.String(), result.Digest)

	_, err = NewOciPuller(nil).Pull(t.Context(), ref, "linux", "s390x", nil, options, io.Discard)
	require.ErrorContains(t, err, "linux/s390x")
}

func TestFetchBytes_VerifiesDescriptor(t *testing.T) {
	data := []byte(`{"name":"rules"}`)
	desc := descriptorForContent(FalcoRulesfileConfigMediaType, data)
	for _, tc := range []struct {
		name    string
		content []byte
		wantErr error
	}{
		{name: "valid", content: data},
		{name: "different bytes", content: []byte(`{"name":"other"}`), wantErr: orascontent.ErrMismatchedDigest},
		{name: "truncated", content: data[:len(data)-1], wantErr: io.ErrUnexpectedEOF},
		{name: "trailing bytes", content: append(append([]byte(nil), data...), '\n'), wantErr: orascontent.ErrTrailingData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fetcher := memoryDescriptorFetcher{desc.Digest.String(): tc.content}
			got, err := fetchBytes(t.Context(), fetcher, &desc)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, data, got)
		})
	}
}

func TestFetchBytes_LimitsMetadataSize(t *testing.T) {
	t.Run("largest allowed", func(t *testing.T) {
		data := make([]byte, maxMetadataBytes)
		desc := descriptorForContent(v1.MediaTypeImageManifest, data)

		got, err := fetchBytes(t.Context(), memoryDescriptorFetcher{desc.Digest.String(): data}, &desc)

		require.NoError(t, err)
		require.Len(t, got, maxMetadataBytes)
	})
	t.Run("one byte more", func(t *testing.T) {
		desc := descriptorForContent(v1.MediaTypeImageManifest, []byte("{}"))
		fetcher := memoryDescriptorFetcher{desc.Digest.String(): []byte("{}")}
		desc.Size = maxMetadataBytes + 1

		_, err := fetchBytes(t.Context(), fetcher, &desc)

		require.ErrorContains(t, err, "allowed for metadata")
	})
}

type testReadCloser struct {
	io.Reader
	closeErr   error
	closeCalls int
}

func (r *testReadCloser) Close() error {
	r.closeCalls++
	return r.closeErr
}

func TestReadAndClose_ErrorPrecedence(t *testing.T) {
	data := []byte("metadata")
	desc := descriptorForContent(FalcoRulesfileConfigMediaType, data)
	readErr := fmt.Errorf("read failed")
	closeErr := fmt.Errorf("close failed")
	for _, tc := range []struct {
		name     string
		reader   io.Reader
		closeErr error
		wantErr  error
	}{
		{name: "valid", reader: bytes.NewReader(data)},
		{name: "close failure", reader: bytes.NewReader(data), closeErr: closeErr, wantErr: closeErr},
		{name: "read failure", reader: iotest.ErrReader(readErr), closeErr: closeErr, wantErr: readErr},
		{name: "digest failure", reader: strings.NewReader("modified"), closeErr: closeErr, wantErr: orascontent.ErrMismatchedDigest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &testReadCloser{Reader: tc.reader, closeErr: tc.closeErr}
			got, err := readAndClose(reader, &desc)
			assert.Equal(t, 1, reader.closeCalls)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, data, got)
		})
	}
}

func TestRegistryCredentialIsolation(t *testing.T) {
	for _, operation := range []string{"Pull", "FetchConfig", "ResolveDigest", "PullFile"} {
		t.Run(operation, func(t *testing.T) {
			handler, digest := testRegistryHandler(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				username, password, ok := r.BasicAuth()
				if !ok || username != "reader" || password != "test-password" {
					w.Header().Set("WWW-Authenticate", `Basic realm="test-registry"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)
			host := strings.TrimPrefix(server.URL, "http://")
			ref := host + "/test/rules@" + digest
			opts := &RegistryOptions{PlainHTTP: true}
			valid := auth.StaticCredential(host, auth.Credential{Username: "reader", Password: "test-password"})
			invalid := auth.StaticCredential(host, auth.Credential{Username: "other-reader", Password: "wrong-password"})

			err := runRegistryOperation(t.Context(), operation, ref, nil, opts)
			require.ErrorIs(t, err, auth.ErrBasicCredentialNotFound)
			require.NoError(t, runRegistryOperation(t.Context(), operation, ref, valid, opts))

			// The authenticated operation must not authorize the next caller.
			assert.ErrorIs(t, runRegistryOperation(t.Context(), operation, ref, nil, opts), auth.ErrBasicCredentialNotFound)
			var unauthorized *errcode.ErrorResponse
			require.ErrorAs(t, runRegistryOperation(t.Context(), operation, ref, invalid, opts), &unauthorized)
			assert.Equal(t, http.StatusUnauthorized, unauthorized.StatusCode)
			require.NoError(t, runRegistryOperation(t.Context(), operation, ref, valid, opts), "failed callers must not poison valid credentials")
		})
	}
}

func TestRegistryTLSIsolation(t *testing.T) {
	for _, operation := range []string{"Pull", "FetchConfig", "ResolveDigest", "PullFile"} {
		t.Run(operation, func(t *testing.T) {
			handler, digest := testRegistryHandler(t)
			server := httptest.NewUnstartedServer(handler)
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			t.Cleanup(server.Close)
			ref := strings.TrimPrefix(server.URL, "https://") + "/test/rules@" + digest

			var authorityErr x509.UnknownAuthorityError
			require.ErrorAs(t, runRegistryOperation(t.Context(), operation, ref, nil, nil), &authorityErr)
			require.NoError(t, runRegistryOperation(t.Context(), operation, ref, nil, &RegistryOptions{InsecureSkipVerify: true}))
			assert.ErrorAs(t, runRegistryOperation(t.Context(), operation, ref, nil, nil), &authorityErr,
				"default clients must still verify TLS after an explicitly insecure pull")
			assert.ErrorAs(t, runRegistryOperation(t.Context(), operation, ref, nil, &RegistryOptions{}), &authorityErr,
				"explicit secure options must not inherit another client's transport")
		})
	}
}

func TestNewRepositoryInsecureTransport(t *testing.T) {
	puller := NewOciPuller(nil)
	transportFor := func(opts *RegistryOptions) http.RoundTripper {
		t.Helper()
		repo, err := puller.newRepository("registry.example/test/rules:1.0.0", nil, opts)
		require.NoError(t, err)
		authClient, ok := repo.Client.(*auth.Client)
		require.True(t, ok)
		return authClient.Client.Transport
	}

	insecure := transportFor(&RegistryOptions{InsecureSkipVerify: true})
	retryTransport, ok := insecure.(*retry.Transport)
	require.True(t, ok, "insecure transport must keep retrying failed requests")
	base, ok := retryTransport.Base.(*http.Transport)
	require.True(t, ok)
	defaults := http.DefaultTransport.(*http.Transport)

	require.NotNil(t, base.TLSClientConfig)
	assert.True(t, base.TLSClientConfig.InsecureSkipVerify)
	assert.NotNil(t, base.Proxy, "proxy environment variables must be honored")
	assert.NotNil(t, base.DialContext, "dials must be bounded by the default timeout")
	assert.Equal(t, defaults.TLSHandshakeTimeout, base.TLSHandshakeTimeout)
	assert.Equal(t, defaults.IdleConnTimeout, base.IdleConnTimeout)
	assert.Equal(t, defaults.MaxIdleConns, base.MaxIdleConns)
	assert.True(t, base.ForceAttemptHTTP2)

	assert.Same(t, retryTransport, transportFor(&RegistryOptions{InsecureSkipVerify: true}),
		"insecure clients must share one connection pool")
	assert.NotSame(t, retryTransport, transportFor(nil))
	assert.NotSame(t, retryTransport, transportFor(&RegistryOptions{}))
}

const testRegistryRules = "- required_engine_version: 0.0.1\n"

// testRegistryHandler serves a real OCI manifest, config and compressed rules layer.
func testRegistryHandler(t *testing.T) (handler http.Handler, rootDigest string) {
	t.Helper()
	return testRegistryHandlerFor(t, testio.TarGz(testio.TarEntry{Name: "rules.yaml", Body: testRegistryRules}))
}

// testRegistryHandlerFor serves a real OCI manifest and config, with layerContent as the rules layer.
func testRegistryHandlerFor(t *testing.T, layerContent []byte) (handler http.Handler, rootDigest string) {
	t.Helper()
	content := memoryDescriptorFetcher{}
	layer := descriptorForContent(FalcoRulesfileLayerMediaType, layerContent)
	content[layer.Digest.String()] = layerContent
	config := content.addJSON(t, FalcoRulesfileConfigMediaType, ArtifactConfig{Name: "test-rules", Version: "1.0.0"})
	manifest := content.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: v1.MediaTypeImageManifest,
		Config:    config,
		Layers:    []v1.Descriptor{layer},
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead && r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var desc v1.Descriptor
		switch r.URL.Path {
		case "/v2/test/rules/manifests/" + manifest.Digest.String():
			desc = manifest
		case "/v2/test/rules/blobs/" + config.Digest.String():
			desc = config
		case "/v2/test/rules/blobs/" + layer.Digest.String():
			desc = layer
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", desc.MediaType)
		w.Header().Set("Content-Length", fmt.Sprint(desc.Size))
		w.Header().Set("Docker-Content-Digest", desc.Digest.String())
		if r.Method == http.MethodGet {
			_, _ = w.Write(content[desc.Digest.String()])
		}
	}), manifest.Digest.String()
}

func runRegistryOperation(ctx context.Context, operation, ref string, creds auth.CredentialFunc, opts *RegistryOptions) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p := NewOciPuller(nil)
	_, wantDigest, _ := strings.Cut(ref, "@")
	switch operation {
	case "Pull":
		var compressed bytes.Buffer
		result, err := p.Pull(ctx, ref, "linux", "arm64", creds, opts, &compressed)
		if err != nil {
			return err
		}
		if result.RootDigest != wantDigest || result.Type != Rulesfile || compressed.Len() == 0 {
			return fmt.Errorf("unexpected pull result: %+v", result)
		}
	case "FetchConfig":
		config, digest, err := p.FetchConfig(ctx, ref, creds, opts)
		if err != nil {
			return err
		}
		if digest != wantDigest || config.Name != "test-rules" {
			return fmt.Errorf("unexpected config %v at digest %s", config, digest)
		}
	case "ResolveDigest":
		digest, err := p.ResolveDigest(ctx, ref, creds, opts)
		if err != nil {
			return err
		}
		if digest != wantDigest {
			return fmt.Errorf("unexpected digest %s", digest)
		}
	case "PullFile":
		var file bytes.Buffer
		if _, err := PullFile(ctx, p, ref, "linux", "arm64", creds, opts, &file); err != nil {
			return err
		}
		if file.String() != testRegistryRules {
			return fmt.Errorf("unexpected rules content: %q", file.String())
		}
	default:
		return fmt.Errorf("unknown registry operation %q", operation)
	}
	return nil
}

func TestCopyVerified(t *testing.T) {
	desc := descriptorForContent(FalcoPluginLayerMediaType, []byte("the layer"))
	for _, tc := range []struct {
		name, body string
		dst        io.Writer
		wantErr    error
	}{
		{name: "the content described", body: "the layer", dst: &bytes.Buffer{}},
		{name: "truncated", body: "the lay", dst: io.Discard, wantErr: io.ErrUnexpectedEOF},
		{name: "trailing bytes", body: "the layer and more", dst: io.Discard, wantErr: orascontent.ErrTrailingData},
		{name: "full destination", body: "the layer", dst: testio.FullWriter{}, wantErr: testio.ErrFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := &testReadCloser{Reader: strings.NewReader(tc.body)}

			err := copyVerified(tc.dst, reader, &desc)

			require.ErrorIs(t, err, tc.wantErr)
			assert.Equal(t, 1, reader.closeCalls)
			if written, ok := tc.dst.(*bytes.Buffer); ok {
				assert.Equal(t, tc.body, written.String())
			}
		})
	}
}

// A layer is tens of MB: it goes to the destination as it arrives. The layer here cannot be compressed,
// so nothing between the registry and the destination can hold it in less than its size.
// It counts what the whole process allocates, so it must not run in parallel.
func TestPull_DoesNotHoldLayerInMemory(t *testing.T) {
	layer := make([]byte, 32<<20)
	_, err := rand.Read(layer)
	require.NoError(t, err)
	handler, digest := testRegistryHandlerFor(t, layer)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/rules@" + digest
	written := &countingWriter{}

	allocated := testio.AllocatedBy(func() {
		_, err = NewOciPuller(nil).Pull(t.Context(), ref, "linux", "amd64", nil, &RegistryOptions{PlainHTTP: true}, written)
	})

	require.NoError(t, err)
	assert.Equal(t, len(layer), written.n)
	assert.Less(t, allocated, uint64(len(layer)/8))
}

type countingWriter struct{ n int }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += len(p)
	return len(p), nil
}

// The real puller reports a layer it has verified and that cannot be extracted.
func TestPullFile_RejectsLayerItCannotExtract(t *testing.T) {
	handler, digest := testRegistryHandlerFor(t, []byte("not an archive"))
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/rules@" + digest

	_, err := PullFile(t.Context(), NewOciPuller(nil), ref, "linux", "amd64", nil, &RegistryOptions{PlainHTTP: true}, io.Discard)

	var extractErr *ExtractError
	require.ErrorAs(t, err, &extractErr)
}

// layerPuller pulls layer in the pieces given, and fails with err once it has written them.
type layerPuller struct {
	Puller
	pieces [][]byte
	err    error
}

func (p layerPuller) Pull(_ context.Context, _, _, _ string, _ auth.CredentialFunc, _ *RegistryOptions, dst io.Writer) (*RegistryResult, error) {
	for _, piece := range p.pieces {
		if _, err := dst.Write(piece); err != nil {
			return nil, fmt.Errorf("unable to read layer: %w", err)
		}
	}
	if p.err != nil {
		return nil, p.err
	}
	return &RegistryResult{Type: Rulesfile}, nil
}

func TestPullFile(t *testing.T) {
	archive := testio.TarGz(testio.TarEntry{Name: "rules.yaml", Body: testRegistryRules})
	reset := errors.New("connection reset")
	// More than anything that reads the archive holds in a buffer of its own.
	padding := bytes.Repeat([]byte("padding"), 1<<16)
	for _, tc := range []struct {
		name        string
		puller      layerPuller
		dst         io.Writer
		wantErr     error
		wantExtract bool
	}{
		{name: "one file", puller: layerPuller{pieces: [][]byte{archive}}},
		{name: "in pieces", puller: layerPuller{pieces: [][]byte{archive[:10], archive[10:]}}},
		// The pull writes on after the archive has ended, and is not left waiting for a reader.
		{name: "layer goes on after the archive", puller: layerPuller{pieces: [][]byte{archive, padding, padding}}},
		{
			name:        "truncated archive",
			puller:      layerPuller{pieces: [][]byte{archive[:len(archive)/2]}},
			wantErr:     io.ErrUnexpectedEOF,
			wantExtract: true,
		},
		{
			name:        "not an archive, with more to pull",
			puller:      layerPuller{pieces: [][]byte{[]byte("not an archive"), archive}},
			wantErr:     gzip.ErrHeader,
			wantExtract: true,
		},
		{name: "full destination", puller: layerPuller{pieces: [][]byte{archive}}, dst: testio.FullWriter{}, wantErr: testio.ErrFull, wantExtract: true},
		// Whatever the extraction makes of a layer that stopped short, what failed is the pull.
		{name: "pull fails half way", puller: layerPuller{pieces: [][]byte{archive[:len(archive)/2]}, err: reset}, wantErr: reset},
		{name: "pull fails after the layer", puller: layerPuller{pieces: [][]byte{archive}, err: reset}, wantErr: reset},
		// A layer that cannot be extracted is still read to its end, where the pull tells that it is
		// not the layer asked for.
		{name: "another layer", puller: layerPuller{pieces: [][]byte{[]byte("not an archive"), padding}, err: orascontent.ErrTrailingData}, wantErr: orascontent.ErrTrailingData},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var file bytes.Buffer
			if tc.dst == nil {
				tc.dst = &file
			}

			result, err := PullFile(t.Context(), tc.puller, "registry.example/rules:1", "linux", "amd64", nil, nil, tc.dst)

			var extractErr *ExtractError
			assert.Equal(t, tc.wantExtract, errors.As(err, &extractErr))
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				// A layer that was pulled says what the artifact is, whatever is wrong with its content.
				assert.Equal(t, tc.wantExtract, result != nil)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, Rulesfile, result.Type)
			assert.Equal(t, testRegistryRules, file.String())
		})
	}
}

func TestPull_RefusesNilDestination(t *testing.T) {
	result, err := NewOciPuller(nil).Pull(t.Context(), "registry.invalid/rules:1", "linux", "amd64", nil, nil, nil)

	require.EqualError(t, err, "nil destination writer")
	require.Nil(t, result)
}

// A registry that has the manifest of an artifact and not its layer.
func TestPull_FailsWhenLayerCannotBeFetched(t *testing.T) {
	handler, digest := testRegistryHandler(t)
	server := tamperedRegistry(t, handler, func(_ *http.Request, response *httptest.ResponseRecorder) {
		if response.Header().Get("Content-Type") == FalcoRulesfileLayerMediaType {
			response.Code = http.StatusNotFound
			response.Body.Reset()
			response.Header().Del("Content-Length")
		}
	})
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/rules@" + digest
	var layer bytes.Buffer

	result, err := NewOciPuller(nil).Pull(t.Context(), ref, "linux", "amd64", nil, &RegistryOptions{PlainHTTP: true}, &layer)

	require.ErrorContains(t, err, "unable to fetch layer for "+ref)
	assert.Nil(t, result)
	assert.Zero(t, layer.Len())
}

// A reference to something that is not a Falco artifact, such as a container image: nothing of it is written.
func TestPull_RefusesLayerThatIsNoFalcoArtifact(t *testing.T) {
	blobs := memoryDescriptorFetcher{}
	layerBody := []byte("image layer")
	layer := descriptorForContent(v1.MediaTypeImageLayerGzip, layerBody)
	blobs[layer.Digest.String()] = layerBody
	manifest := blobs.addJSON(t, v1.MediaTypeImageManifest, v1.Manifest{
		Versioned: specs.Versioned{SchemaVersion: 2},
		MediaType: v1.MediaTypeImageManifest,
		Config:    blobs.addJSON(t, v1.MediaTypeImageConfig, struct{}{}),
		Layers:    []v1.Descriptor{layer},
	})
	server := serveBlobs(t, blobs, "")
	ref := strings.TrimPrefix(server.URL, "http://") + "/test/image@" + manifest.Digest.String()
	var written bytes.Buffer

	result, err := NewOciPuller(nil).Pull(t.Context(), ref, "linux", "amd64", nil, &RegistryOptions{PlainHTTP: true}, &written)

	require.EqualError(t, err, `unknown media type: "`+v1.MediaTypeImageLayerGzip+`"`)
	assert.Nil(t, result)
	assert.Zero(t, written.Len())
}
