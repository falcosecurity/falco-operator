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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"sigs.k8s.io/controller-runtime/pkg/client"

	commonv1alpha1 "github.com/falcosecurity/falco-operator/api/common/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/filesystem"
)

// DefaultRetryDelay is the fallback delay RequeueDelay returns when a RetryableError carries
// no server-advertised Retry-After (a transport error, or a 503 with no header).
const DefaultRetryDelay = 10 * time.Second

// RetryableError wraps a transient FetchOCI failure (transport, availability, or a revision
// that is not ready yet), so the caller can requeue via
// ctrl.Result{RequeueAfter: ...}.
type RetryableError struct {
	Err error
	// RetryAfter is the artifact server's advertised wait (parsed from its Retry-After
	// header), or zero if unavailable; callers should fall back to their own default delay
	// in that case (see RequeueDelay).
	RetryAfter time.Duration
}

func (e *RetryableError) Error() string { return e.Err.Error() }
func (e *RetryableError) Unwrap() error { return e.Err }

// RequeueDelay reports how long a caller should wait before retrying after err. It returns the
// server's advertised Retry-After when err is a *RetryableError that carries one, and a jittered
// DefaultRetryDelay otherwise. ok is false when err isn't retryable, in which case delay is
// meaningless.
func RequeueDelay(err error) (delay time.Duration, ok bool) {
	var retryErr *RetryableError
	if !errors.As(err, &retryErr) {
		return 0, false
	}
	if retryErr.RetryAfter > 0 {
		return wait.Jitter(retryErr.RetryAfter, 0.3), true
	}
	return wait.Jitter(DefaultRetryDelay, 0.5), true
}

// FetchResult is the content of an artifact to store: either Content, the bytes of a ConfigMap or of
// inline content, or StagedPath, the file a download was written to, which ArtifactStore.Store moves
// into place. ContentHash is the SHA-256 hex digest of the content.
type FetchResult struct {
	Content     []byte
	StagedPath  string
	ContentHash string

	// fs is the filesystem StagedPath is on.
	fs filesystem.FileSystem
}

// Discard removes the file of a download. The caller of FetchOCI must call it, whether or not the
// content was stored: it does nothing for content that is not in a file, or once the file was
// moved into place.
func (r FetchResult) Discard() {
	if r.StagedPath != "" && r.fs != nil {
		_ = r.fs.Remove(r.StagedPath)
	}
}

// stageDownload writes what fetch writes, the content of an artifact of kind, to a staged file on
// fsys, and returns it with the hash fetch returned. Every call gets a file of its own, so two
// downloads of the same artifact cannot write over each other.
func stageDownload(fsys filesystem.FileSystem, dirs ArtifactDirs, kind Kind,
	fetch func(dst io.Writer) (contentHash string, err error)) (FetchResult, error) {
	result := FetchResult{fs: fsys}
	path, err := stageFile(fsys, dirs, kind, func(dst io.Writer) (err error) {
		result.ContentHash, err = fetch(dst)
		return err
	})
	if err != nil {
		return FetchResult{}, err
	}
	result.StagedPath = path
	return result, nil
}

// OCIFetcher downloads a pre-extracted artifact binary from the central artifact server.
// The sidecar never touches the OCI registry directly; the server handles that.
// Only content belonging to expectedDigest may be returned successfully.
type OCIFetcher interface {
	FetchOCI(ctx context.Context, namespace, name string, kind Kind, expectedDigest string) (FetchResult, error)
}

// ConfigMapFetcher retrieves artifact content from a Kubernetes ConfigMap.
type ConfigMapFetcher interface {
	FetchConfigMap(ctx context.Context, namespace string, cmRef *commonv1alpha1.ConfigMapRef, kind Kind) (FetchResult, error)
}

// InlineFetcher materializes inline spec content into a FetchResult.
type InlineFetcher interface {
	FetchInline(ctx context.Context, content []byte) (FetchResult, error)
}

// ArtifactFetcher is the combined interface that controllers depend on.
// Tests can mock it as a single unit; production code uses *Fetcher.
type ArtifactFetcher interface {
	OCIFetcher
	ConfigMapFetcher
	InlineFetcher
}

// NodeNameHeader is the HTTP request header FetchOCI sets to this node's name, identifying the
// requesting node to the artifact server.
const NodeNameHeader = "X-Node-Name"

// ArtifactDigestHeader identifies the OCI root manifest or index served by the artifact
// server. It is not the hash of the extracted file (FetchResult.ContentHash).
const ArtifactDigestHeader = "X-Artifact-Digest"

// Fetcher implements ArtifactFetcher.
// OCI: HTTP GET to the central artifact server (no puller, no registry auth).
// ConfigMap: K8s API call.
// Inline: wraps the provided bytes.
type Fetcher struct {
	ServerURL  string
	HTTPClient *http.Client
	K8sClient  client.Client
	// NodeName is this node's name, sent on every FetchOCI request via NodeNameHeader.
	// Empty is fine (e.g. callers that only ever use FetchInline/FetchConfigMap); the
	// header is simply omitted.
	NodeName string
	// FS and Dirs are where FetchOCI writes a download: next to where the store installs it, so that
	// it is moved into place and not copied. Only FetchOCI needs them.
	FS   filesystem.FileSystem
	Dirs ArtifactDirs
}

// ServerPath is the path under which the artifact server serves the artifacts of kind, followed by
// {namespace}/{name}: /v1/artifacts/plugins/ for a Plugin. The client builds its requests from it
// and the server registers its routes with it, so the two cannot drift apart.
func ServerPath(kind Kind) string {
	return "/v1/artifacts/" + strings.ToLower(string(kind)) + "s/"
}

// FetchOCI streams the pre-extracted artifact binary for (namespace, name, type) from the
// central artifact server into a file of its own, without holding it in memory, and returns that
// file with the SHA-256 hex digest of what it wrote. It leaves no file behind when it fails. It makes
// exactly one attempt, requiring the server to confirm expectedDigest. Missing metadata or
// an unconfirmed revision is deferred without accepting the response content.
// A transient failure is returned as a *RetryableError for the caller to requeue via
// ctrl.Result{RequeueAfter: ...} (see RequeueDelay); a permanent failure (a non-503 error
// status, or a failure to build the request, read the body or write the file) is returned as a
// plain error.
func (f *Fetcher) FetchOCI(ctx context.Context, namespace, name string, kind Kind, expectedDigest string) (FetchResult, error) {
	info, err := InfoForKind(kind)
	if err != nil || !info.Accepts(MediumOCI) {
		return FetchResult{}, fmt.Errorf("artifact server does not serve %s artifacts", kind)
	}
	query := url.Values{"digest": {expectedDigest}}
	if info.PlatformSpecific {
		query.Set("os", runtime.GOOS)
		query.Set("arch", runtime.GOARCH)
	}
	rawURL := f.ServerURL + ServerPath(kind) + namespace + "/" + name

	if expectedDigest == "" {
		return FetchResult{}, &RetryableError{Err: fmt.Errorf("OCI digest for %s/%s is not yet resolved", namespace, name)}
	}
	if err := digest.Digest(expectedDigest).Validate(); err != nil {
		return FetchResult{}, fmt.Errorf("invalid expected OCI digest for %s/%s: %w", namespace, name, err)
	}
	if f.ServerURL == "" {
		return FetchResult{}, errors.New("OCI artifacts require an artifact server URL; configure --artifact-server-url or ARTIFACT_SERVER_URL")
	}
	if f.FS == nil {
		return FetchResult{}, errors.New("OCI artifacts require a filesystem to download to")
	}
	rawURL += "?" + query.Encode()

	return stageDownload(f.FS, f.Dirs, kind, func(dst io.Writer) (string, error) {
		contentHash, retryAfter, retryable, err := f.fetchOCIOnce(ctx, rawURL, namespace, name, expectedDigest, dst)
		if err != nil && retryable {
			return "", &RetryableError{Err: err, RetryAfter: retryAfter}
		}
		return contentHash, err
	})
}

// fetchOCIOnce performs a single HTTP GET to the artifact server. retryAfter is the parsed
// Retry-After header value (meaningful only when retryable is true); retryable reports
// whether FetchOCI's caller should retry; true for a transient transport error, a 503,
// or a response that does not confirm the requested revision; false for a permanent
// client error, or a failure building the request, reading the response body or writing it to dst.
func (f *Fetcher) fetchOCIOnce(ctx context.Context, rawURL, namespace, name, expectedDigest string, dst io.Writer) (contentHash string, retryAfter time.Duration, retryable bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, http.NoBody)
	if err != nil {
		return "", 0, false, fmt.Errorf("build artifact server request: %w", err)
	}
	if f.NodeName != "" {
		req.Header.Set(NodeNameHeader, f.NodeName)
	}

	resp, err := f.HTTPClient.Do(req)
	if err != nil {
		return "", 0, true, fmt.Errorf("artifact server request for %s/%s: %w", namespace, name, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		retryable := resp.StatusCode == http.StatusServiceUnavailable
		var ra time.Duration
		if retryable {
			if secs, parseErr := strconv.Atoi(resp.Header.Get("Retry-After")); parseErr == nil && secs > 0 {
				ra = time.Duration(secs) * time.Second
			}
		}
		return "", ra, retryable, fmt.Errorf("artifact server returned %d for %s/%s", resp.StatusCode, namespace, name)
	}

	if got := resp.Header.Get(ArtifactDigestHeader); got != expectedDigest {
		return "", 0, true, fmt.Errorf("artifact server did not confirm OCI digest for %s/%s: expected %s, got %q", namespace, name, expectedDigest, got)
	}

	h := sha256.New()
	out := &failingWriter{Writer: dst}
	if _, err := io.Copy(io.MultiWriter(out, h), resp.Body); err != nil {
		if out.failed {
			return "", 0, false, fmt.Errorf("write artifact %s/%s: %w", namespace, name, err)
		}
		return "", 0, false, fmt.Errorf("read artifact server response body: %w", err)
	}

	return hex.EncodeToString(h.Sum(nil)), 0, false, nil
}

// FetchConfigMap fetches the content for kind from the referenced ConfigMap.
func (f *Fetcher) FetchConfigMap(ctx context.Context, namespace string, cmRef *commonv1alpha1.ConfigMapRef, kind Kind) (FetchResult, error) {
	info, err := InfoForKind(kind)
	if err != nil || info.ConfigMapKey == "" {
		return FetchResult{}, fmt.Errorf("a %s cannot be read from a ConfigMap", kind)
	}
	dataKey := info.ConfigMapKey

	cm := &corev1.ConfigMap{}
	if err := f.K8sClient.Get(ctx, client.ObjectKey{Name: cmRef.Name, Namespace: namespace}, cm); err != nil {
		return FetchResult{}, err
	}

	data, ok := cm.Data[dataKey]
	if !ok {
		return FetchResult{}, fmt.Errorf("ConfigMap %s/%s missing expected key %q", namespace, cmRef.Name, dataKey)
	}

	content := []byte(data)
	h := sha256.Sum256(content)
	return FetchResult{
		Content:     content,
		ContentHash: hex.EncodeToString(h[:]),
	}, nil
}

// FetchInline wraps inline content bytes into a FetchResult.
// Inline content is always YAML (rules or config), never a plugin binary.
func (f *Fetcher) FetchInline(_ context.Context, content []byte) (FetchResult, error) {
	h := sha256.Sum256(content)
	return FetchResult{
		Content:     content,
		ContentHash: hex.EncodeToString(h[:]),
	}, nil
}

// failingWriter records whether the writer it wraps failed, which tells a copy that could not be
// written from one that could not be read.
type failingWriter struct {
	io.Writer
	failed bool
}

func (w *failingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	w.failed = w.failed || err != nil || n < len(p)
	return n, err
}
