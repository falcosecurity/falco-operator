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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testFetchDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// downloading has f download to directories of the test.
func downloading(t *testing.T, f *Fetcher) *Fetcher {
	t.Helper()
	store := newDiskStore(t)
	f.FS, f.Dirs = store.FS, store.Dirs
	return f
}

// downloaded returns the content of what a fetcher downloaded.
func downloaded(t *testing.T, result FetchResult) string {
	t.Helper()
	content, err := os.ReadFile(result.StagedPath)
	require.NoError(t, err)
	return string(content)
}

// downloads returns the files f has downloaded and not discarded, of every kind.
func downloads(t *testing.T, f *Fetcher) []string {
	t.Helper()
	kinds := Kinds()
	files := make([]string, 0, len(kinds))
	for i := range kinds {
		files = append(files, stagedFiles(t, filepath.Join(kinds[i].Dir(f.Dirs), "any"))...)
	}
	return files
}

func TestFetcher_FetchOCI(t *testing.T) {
	tests := []struct {
		name            string
		kind            Kind
		nodeName        string
		handler         http.HandlerFunc
		wantErrContains string
		wantContent     string
		wantNodeHeader  string // "" means: assert the header is absent entirely
	}{
		{
			name:     "plugin request includes os/arch query and node header",
			kind:     KindPlugin,
			nodeName: "node-1",
			handler: func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, runtime.GOOS, r.URL.Query().Get("os"))
				assert.Equal(t, runtime.GOARCH, r.URL.Query().Get("arch"))
				_, _ = w.Write([]byte("binary-content"))
			},
			wantContent:    "binary-content",
			wantNodeHeader: "node-1",
		},
		{
			name:     "rulesfile request has no os/arch query",
			kind:     KindRulesfile,
			nodeName: "node-2",
			handler: func(w http.ResponseWriter, r *http.Request) {
				assert.Empty(t, r.URL.Query().Get("os"))
				assert.Empty(t, r.URL.Query().Get("arch"))
				_, _ = w.Write([]byte("rule content"))
			},
			wantContent:    "rule content",
			wantNodeHeader: "node-2",
		},
		{
			name:     "empty NodeName omits the header entirely",
			kind:     KindRulesfile,
			nodeName: "",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("x"))
			},
			wantContent:    "x",
			wantNodeHeader: "",
		},
		{
			// RetryableError.Error() forwards the wrapped error's message regardless of retryability.
			name: "non-200 status returns an error",
			kind: KindRulesfile,
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
			wantErrContains: "returned 503",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var nodeHeaderSeen string
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nodeHeaderSeen = r.Header.Get(NodeNameHeader)
				assert.Equal(t, testFetchDigest, r.URL.Query().Get("digest"))
				w.Header().Set(ArtifactDigestHeader, testFetchDigest)
				tt.handler(w, r)
			}))
			srv.Start()
			defer srv.Close()

			f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client(), NodeName: tt.nodeName})
			result, err := f.FetchOCI(context.Background(), "ns", "name", tt.kind, testFetchDigest)

			if tt.wantErrContains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErrContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantContent, downloaded(t, result))
			h := sha256.Sum256([]byte(tt.wantContent))
			assert.Equal(t, hex.EncodeToString(h[:]), result.ContentHash)

			if tt.wantNodeHeader == "" {
				assert.Empty(t, nodeHeaderSeen, "NodeNameHeader must be omitted when NodeName is empty")
			} else {
				assert.Equal(t, tt.wantNodeHeader, nodeHeaderSeen)
			}
		})
	}
}

func TestFetcher_FetchOCI_UnsupportedType(t *testing.T) {
	f := downloading(t, &Fetcher{ServerURL: "http://example.invalid", HTTPClient: http.DefaultClient})
	_, err := f.FetchOCI(context.Background(), "ns", "name", KindConfig, testFetchDigest)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not serve Config artifacts")
}

func TestFetcher_FetchOCI_RequestError(t *testing.T) {
	// A ServerURL containing a raw control character makes http.NewRequestWithContext fail to build the request.
	// The resulting error is permanent, not retryable.
	f := downloading(t, &Fetcher{ServerURL: "http://\x7f", HTTPClient: http.DefaultClient})
	_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "build artifact server request")
	var retryErr *RetryableError
	assert.NotErrorAs(t, err, &retryErr, "a build-request failure must not be retryable")
}

func TestFetcher_FetchOCI_MissingServerURL(t *testing.T) {
	for _, kind := range []Kind{KindPlugin, KindRulesfile} {
		t.Run(string(kind), func(t *testing.T) {
			fetcher := downloading(t, &Fetcher{HTTPClient: http.DefaultClient})
			result, err := fetcher.FetchOCI(t.Context(), "ns", "name", kind, testFetchDigest)
			require.EqualError(t, err, "OCI artifacts require an artifact server URL; configure --artifact-server-url or ARTIFACT_SERVER_URL")
			require.Empty(t, result)
			var retryErr *RetryableError
			require.NotErrorAs(t, err, &retryErr)
		})
	}
}

// A fetcher that was given nowhere to download to says so, and asks the server for nothing.
func TestFetcher_FetchOCI_MissingFilesystem(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("requested an artifact it cannot download")
	}))
	t.Cleanup(srv.Close)
	f := &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()}

	result, err := f.FetchOCI(t.Context(), "ns", "name", KindRulesfile, testFetchDigest)

	require.EqualError(t, err, "OCI artifacts require a filesystem to download to")
	require.Empty(t, result)
	_, retryable := RequeueDelay(err)
	require.False(t, retryable)
}

func TestFetcher_FetchOCI_ClientDoError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.Close() // closed before use: any request against it fails at the transport level

	f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
	_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "artifact server request for ns/name")
	// A transport-level failure is retryable; this test only checks the error message text.
}

// errBodyTransport returns a 200 response whose body always errors on read.
type errBodyTransport struct{}

func (errBodyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(iotest.ErrReader(errors.New("body read error"))),
		Header:     http.Header{ArtifactDigestHeader: []string{testFetchDigest}},
	}, nil
}

func TestFetcher_FetchOCI_BodyReadError(t *testing.T) {
	// A body-read failure is permanent and not retryable.
	f := downloading(t, &Fetcher{ServerURL: "http://example.invalid", HTTPClient: &http.Client{Transport: errBodyTransport{}}})
	_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read artifact server response body: body read error")
	var retryErr *RetryableError
	assert.NotErrorAs(t, err, &retryErr, "a body-read failure must not be retryable")
}

// TestFetcher_FetchOCI_Retryable asserts FetchOCI makes exactly one attempt (never blocking
// on a retry loop), and that transient failures come back as *RetryableError (with RetryAfter
// populated from the server's header when present) while permanent failures don't.
func TestFetcher_FetchOCI_Retryable(t *testing.T) {
	t.Run("503 with Retry-After header", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
		_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
		require.Error(t, err)

		var retryErr *RetryableError
		require.ErrorAs(t, err, &retryErr)
		assert.Equal(t, 5*time.Second, retryErr.RetryAfter)
		assert.EqualValues(t, 1, calls.Load(), "FetchOCI must make exactly one attempt")
	})

	t.Run("503 without Retry-After header", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
		_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
		require.Error(t, err)

		var retryErr *RetryableError
		require.ErrorAs(t, err, &retryErr)
		assert.Zero(t, retryErr.RetryAfter)
	})

	t.Run("transport error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.Close() // closed before use: any request against it fails at the transport level

		f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
		_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
		require.Error(t, err)

		var retryErr *RetryableError
		require.ErrorAs(t, err, &retryErr)
		assert.Zero(t, retryErr.RetryAfter)
	})

	t.Run("permanent 400 is not retryable", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer srv.Close()

		f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
		_, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, testFetchDigest)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "returned 400")

		var retryErr *RetryableError
		assert.NotErrorAs(t, err, &retryErr)
		assert.EqualValues(t, 1, calls.Load())
	})
}

func TestRequeueDelay(t *testing.T) {
	t.Run("non-retryable error", func(t *testing.T) {
		_, ok := RequeueDelay(errors.New("permanent failure"))
		assert.False(t, ok)
	})

	t.Run("RetryableError with a server-advertised RetryAfter", func(t *testing.T) {
		base := 7 * time.Second
		delay, ok := RequeueDelay(&RetryableError{Err: errors.New("x"), RetryAfter: base})
		require.True(t, ok)
		// wait.Jitter(base, 0.3) returns a value in [base, 1.3*base).
		assert.GreaterOrEqual(t, delay, base)
		assert.Less(t, delay, base+base*3/10+time.Millisecond)
	})

	t.Run("RetryableError with no RetryAfter falls back to a jittered default", func(t *testing.T) {
		delay, ok := RequeueDelay(&RetryableError{Err: errors.New("x")})
		require.True(t, ok)
		// wait.Jitter(DefaultRetryDelay, 0.5) returns a value in [DefaultRetryDelay,
		// 1.5*DefaultRetryDelay).
		assert.GreaterOrEqual(t, delay, DefaultRetryDelay)
		assert.Less(t, delay, DefaultRetryDelay+DefaultRetryDelay/2)
	})
}

func TestFetcher_FetchOCI_RequiresConfirmedDigest(t *testing.T) {
	for _, kind := range []Kind{KindPlugin, KindRulesfile} {
		t.Run(string(kind), func(t *testing.T) {
			for _, tc := range []struct{ name, servedDigest string }{
				{name: "older server without digest"},
				{name: "different revision", servedDigest: "sha256:2222222222222222222222222222222222222222222222222222222222222222"},
				{name: "confirmed revision", servedDigest: testFetchDigest},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var calls atomic.Int32
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						assert.Equal(t, testFetchDigest, r.URL.Query().Get("digest"))
						if tc.servedDigest != "" {
							w.Header().Set(ArtifactDigestHeader, tc.servedDigest)
						}
						_, _ = w.Write([]byte("artifact bytes"))
					}))
					defer srv.Close()
					f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
					result, err := f.FetchOCI(context.Background(), "ns", "name", kind, testFetchDigest)
					assert.EqualValues(t, 1, calls.Load())
					if tc.servedDigest != testFetchDigest {
						var retryErr *RetryableError
						require.ErrorAs(t, err, &retryErr)
						require.Empty(t, result)
						require.Empty(t, downloads(t, f), "unconfirmed bytes must not reach the local store")
					} else {
						require.NoError(t, err)
						require.Equal(t, "artifact bytes", downloaded(t, result))
					}
				})
			}
		})
	}
}

func TestFetcher_FetchOCI_RequiresResolvedDigest(t *testing.T) {
	for _, tc := range []struct {
		name, expectedDigest string
		retryable            bool
	}{
		{name: "metadata not ready", retryable: true},
		{name: "malformed digest", expectedDigest: "sha256:not-a-digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
			result, err := f.FetchOCI(context.Background(), "ns", "name", KindRulesfile, tc.expectedDigest)
			require.Error(t, err)
			require.Empty(t, result)
			var retryErr *RetryableError
			require.Equal(t, tc.retryable, errors.As(err, &retryErr))
			require.Zero(t, calls.Load(), "never issue an unversioned request")
		})
	}
}

func TestFetcher_FetchOCI_WriteError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(ArtifactDigestHeader, testFetchDigest)
		_, _ = w.Write([]byte("artifact bytes"))
	}))
	t.Cleanup(srv.Close)
	f := downloading(t, &Fetcher{ServerURL: srv.URL, HTTPClient: srv.Client()})
	f.FS = unwritableFS{FileSystem: f.FS}

	result, err := f.FetchOCI(t.Context(), "ns", "name", KindRulesfile, testFetchDigest)

	require.ErrorContains(t, err, "write artifact ns/name: input/output error")
	_, retryable := RequeueDelay(err)
	assert.False(t, retryable)
	assert.Empty(t, result)
	assert.Empty(t, downloads(t, f))
}

// What is wrong with the request is reported before what is wrong with the fetcher: a digest that is
// not resolved yet is retried, whatever else is missing.
func TestFetcher_FetchOCI_UnresolvedDigestIsRetriedWhateverElseIsMissing(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	for name, f := range map[string]*Fetcher{
		"no server URL": downloading(t, &Fetcher{HTTPClient: srv.Client()}),
		"no filesystem": {ServerURL: srv.URL, HTTPClient: srv.Client()},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.FetchOCI(t.Context(), "ns", "name", KindRulesfile, "")
			_, retryable := RequeueDelay(err)
			assert.True(t, retryable, err)
		})
	}
}
