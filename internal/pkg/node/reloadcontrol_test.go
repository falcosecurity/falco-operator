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

package node

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
	"github.com/falcosecurity/falco-operator/internal/pkg/artifact"
	"github.com/falcosecurity/falco-operator/internal/pkg/compat"
	compatfake "github.com/falcosecurity/falco-operator/internal/pkg/compat/fake"
	fsfake "github.com/falcosecurity/falco-operator/internal/pkg/filesystem/fake"
	"github.com/falcosecurity/falco-operator/internal/testutil"
)

// fakeReloadControl stands in for Falco's reload_control listener on a Unix socket. A POST
// answers with the current status as the baseline and then applies onPost to it, so the GETs
// that follow observe the outcome of the request.
type fakeReloadControl struct {
	mu     sync.Mutex
	status reloadStatus
	onPost func(*reloadStatus)
	posts  atomic.Int32
}

// serve answers on the Unix socket at path socket until the test ends.
func (f *fakeReloadControl) serve(t *testing.T, socket string) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
	require.NoError(t, err)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path != "/reload" || r.URL.RawQuery != "" || r.ContentLength != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		baseline := f.status
		if r.Method == http.MethodPost {
			f.posts.Add(1)
			w.WriteHeader(http.StatusAccepted)
			if f.onPost != nil {
				f.onPost(&f.status)
			}
		}
		_ = json.NewEncoder(w).Encode(baseline)
	}))
	srv.Listener = listener
	srv.Start()
	t.Cleanup(srv.Close)
}

const (
	errNeverApplied = "waiting for falco to apply the reload"
	errPost         = "POST /reload"
)

// socketDir returns a new directory for a Unix socket. It is not t.TempDir(): a socket path is
// limited to about a hundred bytes, which a long TMPDIR plus the test's name exceeds.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rc") //nolint:usetesting // t.TempDir() is too long, see above
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// start serves f on a new Unix socket and returns the socket's path.
func (f *fakeReloadControl) start(t *testing.T) string {
	t.Helper()
	socket := filepath.Join(socketDir(t), "control.sock")
	f.serve(t, socket)
	return socket
}

func testReloadControlClient(socket string) *reloadControlClient {
	c := newReloadControlClient(socket)
	c.pollInterval = 5 * time.Millisecond
	return c
}

// reloadOnce requests a reload and waits for its outcome, as the coordinator does.
func reloadOnce(ctx context.Context, c *reloadControlClient) error {
	baseline, err := c.request(ctx)
	if err != nil {
		return err
	}
	return c.await(ctx, baseline)
}

// A file corrected after a rejection: the earlier rejection is still what Falco reports while it
// loads the new one, and it must not be taken for the outcome of the new request.
func TestReloadControlClient_AppliedAfterAnEarlierRejectionIsStillReported(t *testing.T) {
	falco := &fakeReloadControl{
		status: reloadStatus{InstanceID: "a", StartedGeneration: 3, AppliedGeneration: 2, RejectedGeneration: 3},
		onPost: func(s *reloadStatus) { s.StartedGeneration = 4 },
	}
	client := testReloadControlClient(falco.start(t))
	go func() {
		time.Sleep(10 * client.pollInterval)
		falco.mu.Lock()
		defer falco.mu.Unlock()
		falco.status.AppliedGeneration = 4
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, reloadOnce(ctx, client))
}

func TestReloadControlClient_Reload(t *testing.T) {
	ready := reloadStatus{InstanceID: "a", StartedGeneration: 3, AppliedGeneration: 3}

	tests := []struct {
		name    string
		onPost  func(*reloadStatus)
		wantErr string
	}{
		{
			name: "applied",
			onPost: func(s *reloadStatus) {
				s.StartedGeneration, s.AppliedGeneration = 4, 4
			},
		},
		{
			name: "rejected",
			onPost: func(s *reloadStatus) {
				s.StartedGeneration, s.RejectedGeneration = 4, 4
			},
			wantErr: errReloadRejected.Error(),
		},
		{
			name: "applied after an earlier rejection",
			onPost: func(s *reloadStatus) {
				s.StartedGeneration, s.RejectedGeneration, s.AppliedGeneration = 5, 4, 5
			},
		},
		{
			// The new process loaded the files on disk when it started: nothing is left to ask for.
			name: "falco restarted and applied its configuration",
			onPost: func(s *reloadStatus) {
				*s = reloadStatus{InstanceID: "b", StartedGeneration: 1, AppliedGeneration: 1}
			},
		},
		{
			name: "falco restarted and has not applied its configuration yet",
			onPost: func(s *reloadStatus) {
				*s = reloadStatus{InstanceID: "b", StartedGeneration: 1}
			},
			wantErr: errNeverApplied,
		},
		{
			name:    "never applied",
			onPost:  func(s *reloadStatus) { s.StartedGeneration = 4 },
			wantErr: errNeverApplied,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			falco := &fakeReloadControl{status: ready, onPost: tt.onPost}
			client := testReloadControlClient(falco.start(t))

			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			err := reloadOnce(ctx, client)

			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// Anything but the answers Falco documents is an error, never a rejection: a rejection is not retried.
func TestReloadControlClient_UnexpectedResponses(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{
			name:    "the request is refused",
			handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
			wantErr: errPost,
		},
		{
			name: "the answer to the request is not JSON",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte("not json"))
			},
			wantErr: errPost,
		},
		{
			name: "the status is never readable",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					w.WriteHeader(http.StatusAccepted)
					_, _ = w.Write([]byte(`{"instance_id":"a","started_generation":2}`))
					return
				}
				_, _ = w.Write([]byte("{"))
			},
			wantErr: errNeverApplied,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			socket := filepath.Join(socketDir(t), "control.sock")
			listener, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket)
			require.NoError(t, err)
			srv := httptest.NewUnstartedServer(tt.handler)
			srv.Listener = listener
			srv.Start()
			t.Cleanup(srv.Close)

			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			err = reloadOnce(ctx, testReloadControlClient(socket))
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotErrorIs(t, err, errReloadRejected)
		})
	}
}

// The socket given to the node is the one its coordinator reloads through; without one it signals.
func TestNew_ReloadControlSocket(t *testing.T) {
	newNode := func(socket string) *Node {
		cl := fake.NewClientBuilder().Build()
		n, err := New(&Config{
			Fetcher:             newTestFetcher(cl),
			Client:              cl,
			NodeName:            testutil.TestNodeName,
			Namespace:           testutil.TestNamespace,
			FalcoBaseURL:        compat.DefaultBaseURL,
			ReloadCooldown:      DefaultReloadCooldown,
			ReloadControlSocket: socket,
			Store:               &artifact.LocalStore{FS: fsfake.NewMockFileSystem(), Dirs: artifact.DefaultArtifactDirs()},
			FalcoFetcher:        compatfake.NewMockVersionsFetcher(nil),
		})
		require.NoError(t, err)
		return n
	}

	assert.Nil(t, newNode("").reload.control)

	falco := &fakeReloadControl{
		status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
		onPost: func(s *reloadStatus) { s.StartedGeneration, s.AppliedGeneration = 2, 2 },
	}
	n := newNode(falco.start(t))
	require.NotNil(t, n.reload.control)
	require.NoError(t, reloadOnce(t.Context(), n.reload.control))
	assert.Equal(t, int32(1), falco.posts.Load())
	assert.NotNil(t, n.reload.onRejected)
	assert.NotNil(t, n.reload.onFailed)
	assert.NotNil(t, n.reload.onUnsupported)
}

func TestReloadControlClient_NoListener(t *testing.T) {
	client := testReloadControlClient(filepath.Join(socketDir(t), "missing.sock"))
	err := reloadOnce(t.Context(), client)
	require.ErrorContains(t, err, "POST /reload")
	assert.NotErrorIs(t, err, errReloadRejected)
}

func TestReloadCoordinator_ControlSocket(t *testing.T) {
	newCoordinator := func(socket string) *reloadCoordinator {
		rc := newTestCoordinator("", &fakeProcFinder{}, nil)
		rc.control = testReloadControlClient(socket)
		return rc
	}

	t.Run("reloads through the socket without signaling", func(t *testing.T) {
		falco := &fakeReloadControl{
			status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
			onPost: func(s *reloadStatus) {
				s.StartedGeneration++
				s.AppliedGeneration = s.StartedGeneration
			},
		}
		var rejections atomic.Int32
		rc := newCoordinator(falco.start(t))
		rc.onRejected = func(context.Context) { rejections.Add(1) }
		finder := rc.procFinder.(*fakeProcFinder)
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return falco.posts.Load() == 1 }, time.Second, time.Millisecond)
		rc.notifyWrite()
		require.Eventually(t, func() bool { return falco.posts.Load() == 2 }, time.Second, time.Millisecond)
		assert.Zero(t, rejections.Load(), "a Falco that applies its reloads rejects nothing")
		assert.Zero(t, finder.calls.Load(), "the Falco PID must not be looked up when a control socket is set")
	})

	t.Run("retries until the listener is up", func(t *testing.T) {
		socket := filepath.Join(socketDir(t), "control.sock")
		falco := &fakeReloadControl{
			status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
			onPost: func(s *reloadStatus) { s.StartedGeneration, s.AppliedGeneration = 2, 2 },
		}
		rc := newCoordinator(socket)
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		time.Sleep(2 * rc.retryInterval)
		falco.serve(t, socket)
		require.Eventually(t, func() bool { return falco.posts.Load() == 1 }, time.Second, time.Millisecond,
			"the reload must be requested again without another write")
	})

	// falcoVersionSrv stands in for the /versions endpoint of a Falco of the given version.
	falcoVersionSrv := func(t *testing.T, falcoVersion string, fetches *atomic.Int32) string {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fetches.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{compat.CapabilityFalcoVersion: falcoVersion})
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	t.Run("keeps reporting a Falco too old for the socket, at the slow pace", func(t *testing.T) {
		var fetches atomic.Int32
		reported := make(chan string, 2)
		rc := newCoordinator(filepath.Join(socketDir(t), "missing.sock"))
		rc.falcoURL = falcoVersionSrv(t, "0.44.1", &fetches)
		rc.slowRetryInterval = 20 * rc.retryInterval
		rc.onUnsupported = func(_ context.Context, falcoVersion string) { reported <- falcoVersion }
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		for range 2 {
			select {
			case falcoVersion := <-reported:
				assert.Equal(t, "0.44.1", falcoVersion)
			case <-time.After(5 * time.Second):
				t.Fatal("the unsupported Falco was not reported")
			}
		}
		assert.LessOrEqual(t, fetches.Load(), int32(3), "it must not be retried at the fast pace")
	})

	t.Run("a failure from before Falco was known to be too old does not shorten a later grace", func(t *testing.T) {
		var versionsDown atomic.Bool
		versionsDown.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if versionsDown.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{compat.CapabilityFalcoVersion: "0.44.1"})
		}))
		t.Cleanup(srv.Close)
		reported := make(chan string, 8)
		var failures atomic.Int32
		rc := newCoordinator(filepath.Join(socketDir(t), "missing.sock"))
		rc.falcoURL = srv.URL
		rc.failureGrace = 400 * time.Millisecond
		rc.onUnsupported = func(_ context.Context, falcoVersion string) { reported <- falcoVersion }
		rc.onFailed = func(context.Context, error) { failures.Add(1) }
		go func() { _ = rc.Start(t.Context()) }()

		// Falco is still starting: the reload fails and nothing tells its version yet.
		rc.notifyWrite()
		time.Sleep(2 * rc.retryInterval)
		versionsDown.Store(false)
		select {
		case <-reported:
		case <-time.After(5 * time.Second):
			t.Fatal("the unsupported Falco was not reported")
		}

		// Much later its version cannot be read for a moment: the grace starts then.
		time.Sleep(rc.failureGrace + 100*time.Millisecond)
		versionsDown.Store(true)
		rc.notifyWrite()
		time.Sleep(rc.failureGrace / 4)
		assert.Zero(t, failures.Load(), "the failure must not be reported before the grace has passed")
	})

	t.Run("keeps retrying while a recent Falco has no listener yet", func(t *testing.T) {
		var fetches atomic.Int32
		rc := newCoordinator(filepath.Join(socketDir(t), "missing.sock"))
		rc.falcoURL = falcoVersionSrv(t, "0.45.2", &fetches)
		rc.onUnsupported = func(context.Context, string) { t.Error("a recent Falco must not be reported") }
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return fetches.Load() >= 3 }, time.Second, time.Millisecond,
			"the reload must be retried")
	})

	// A listener that is not up yet is what a starting Falco looks like, so it is not reported at once.
	t.Run("does not report a reload that has only just started failing", func(t *testing.T) {
		var fetches atomic.Int32
		rc := newCoordinator(filepath.Join(socketDir(t), "missing.sock"))
		rc.falcoURL = falcoVersionSrv(t, "0.45.2", &fetches)
		rc.onFailed = func(context.Context, error) { t.Error("a failure within the grace period must not be reported") }
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return fetches.Load() >= 3 }, time.Second, time.Millisecond)
	})

	t.Run("reports a reload that keeps failing and retries it slowly", func(t *testing.T) {
		var fetches, failures atomic.Int32
		rc := newCoordinator(filepath.Join(socketDir(t), "missing.sock"))
		rc.falcoURL = falcoVersionSrv(t, "0.45.2", &fetches)
		rc.failureGrace = 3 * rc.retryInterval
		rc.onFailed = func(_ context.Context, err error) {
			assert.ErrorContains(t, err, errPost)
			failures.Add(1)
		}
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return failures.Load() == 1 }, time.Second, time.Millisecond)
		attempts := fetches.Load()
		assert.Greater(t, attempts, int32(1), "the reload is retried quickly at first")
		time.Sleep(4 * rc.retryInterval)
		assert.Equal(t, attempts, fetches.Load(), "once reported, the reload is retried at the slow interval")

		// A write asks again without waiting for the slow retry.
		rc.notifyWrite()
		require.Eventually(t, func() bool { return failures.Load() == 2 }, time.Second, time.Millisecond)
	})

	t.Run("reports a Falco that accepts the request and then goes silent", func(t *testing.T) {
		falco := &fakeReloadControl{
			status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
			onPost: func(s *reloadStatus) { s.StartedGeneration++ },
		}
		failed := make(chan error, 1)
		rc := newCoordinator(falco.start(t))
		rc.falcoURL = falcoVersionSrv(t, "0.45.2", new(atomic.Int32))
		rc.waitTimeout = time.Hour
		rc.reloadTimeout = 50 * time.Millisecond
		rc.slowRetryInterval = rc.retryInterval
		rc.failureGrace = 0
		var failures atomic.Int32
		rc.onFailed = func(_ context.Context, err error) {
			failures.Add(1)
			select {
			case failed <- err:
			default:
			}
		}
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		select {
		case err := <-failed:
			assert.ErrorContains(t, err, errNeverApplied)
		case <-time.After(5 * time.Second):
			t.Fatal("the reload must be given up after reloadTimeout, not waitTimeout")
		}

		// The request stands: it is awaited again, not repeated, which would restart Falco.
		require.Eventually(t, func() bool { return failures.Load() >= 3 }, 5*time.Second, time.Millisecond)
		assert.Equal(t, int32(1), falco.posts.Load(), "the reload must not be requested again")

		// Falco answers at last, and the next write is a new request.
		falco.mu.Lock()
		falco.status.AppliedGeneration = falco.status.StartedGeneration
		falco.mu.Unlock()
		settled := failures.Load() + 1
		time.Sleep(4 * rc.reloadTimeout)
		assert.LessOrEqual(t, failures.Load(), settled, "an applied reload is no longer reported as failing")
		rc.notifyWrite()
		require.Eventually(t, func() bool { return falco.posts.Load() == 2 }, 5*time.Second, time.Millisecond)
	})

	t.Run("starts over once Falco answers", func(t *testing.T) {
		socket := filepath.Join(socketDir(t), "control.sock")
		var failures atomic.Int32
		rc := newCoordinator(socket)
		rc.falcoURL = falcoVersionSrv(t, "0.45.2", new(atomic.Int32))
		rc.failureGrace = 3 * rc.retryInterval
		rc.slowRetryInterval = rc.retryInterval
		rc.onFailed = func(context.Context, error) { failures.Add(1) }
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return failures.Load() >= 1 }, time.Second, time.Millisecond)
		falco := &fakeReloadControl{
			status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
			onPost: func(s *reloadStatus) { s.StartedGeneration++; s.AppliedGeneration = s.StartedGeneration },
		}
		falco.serve(t, socket)
		require.Eventually(t, func() bool { return falco.posts.Load() >= 1 }, time.Second, time.Millisecond)
		reported := failures.Load()
		time.Sleep(4 * rc.retryInterval)
		assert.Equal(t, reported, failures.Load(), "an applied reload ends the failure")
	})

	t.Run("does not retry a rejected reload", func(t *testing.T) {
		falco := &fakeReloadControl{
			status: reloadStatus{InstanceID: "a", StartedGeneration: 1, AppliedGeneration: 1},
			onPost: func(s *reloadStatus) {
				s.StartedGeneration++
				s.RejectedGeneration = s.StartedGeneration
			},
		}
		var rejections atomic.Int32
		rc := newCoordinator(falco.start(t))
		rc.onRejected = func(context.Context) { rejections.Add(1) }
		go func() { _ = rc.Start(t.Context()) }()

		rc.notifyWrite()
		require.Eventually(t, func() bool { return rejections.Load() == 1 }, time.Second, time.Millisecond,
			"the rejection must be reported")
		time.Sleep(4 * rc.retryInterval)
		assert.Equal(t, int32(1), falco.posts.Load(), "a rejected reload must wait for the next write")
	})
}

func TestNode_ReportReloadRejected(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testutil.Scheme(t, artifactv1alpha1.AddToScheme)).
		WithObjects(testutil.NewTestArtifactNode()).Build()
	n := newTestNodeFor(t, cl)
	recorder := events.NewFakeRecorder(1)
	n.recorder = recorder

	n.reportReloadRejected(t.Context())

	select {
	case event := <-recorder.Events:
		assert.Contains(t, event, "Warning ReloadRejected")
		assert.Contains(t, event, "keeps its previous configuration")
	default:
		t.Fatal("no event was recorded")
	}
}

func TestNode_ReportReloadFailed(t *testing.T) {
	cl := fake.NewClientBuilder().WithScheme(testutil.Scheme(t, artifactv1alpha1.AddToScheme)).
		WithObjects(testutil.NewTestArtifactNode()).Build()
	n := newTestNodeFor(t, cl)
	recorder := events.NewFakeRecorder(1)
	n.recorder = recorder

	n.reportReloadFailed(t.Context(), errors.New("dial unix /run/falco/control.sock: no such file"))

	select {
	case event := <-recorder.Events:
		assert.Contains(t, event, "Warning ReloadFailed")
		assert.Contains(t, event, "no such file")
	default:
		t.Fatal("no event was recorded")
	}
}

func TestNode_ReportReloadControlUnsupported(t *testing.T) {
	t.Run("records a warning on the ArtifactNode", func(t *testing.T) {
		cl := fake.NewClientBuilder().WithScheme(testutil.Scheme(t, artifactv1alpha1.AddToScheme)).
			WithObjects(testutil.NewTestArtifactNode()).Build()
		n := newTestNodeFor(t, cl)
		recorder := events.NewFakeRecorder(1)
		n.recorder = recorder

		n.reportReloadControlUnsupported(t.Context(), "0.44.1")

		select {
		case event := <-recorder.Events:
			assert.Contains(t, event, "Warning ReloadControlUnsupported")
			assert.Contains(t, event, "Falco 0.44.1 has no reload control socket (requires 0.45.0 or later)")
			assert.Contains(t, event, "spec.version")
		default:
			t.Fatal("no event was recorded")
		}
	})

	t.Run("records nothing without an ArtifactNode", func(t *testing.T) {
		cl := fake.NewClientBuilder().WithScheme(testutil.Scheme(t, artifactv1alpha1.AddToScheme)).Build()
		n := newTestNodeFor(t, cl)
		recorder := events.NewFakeRecorder(1)
		n.recorder = recorder

		n.reportReloadControlUnsupported(t.Context(), "0.44.1")

		assert.Empty(t, recorder.Events)
	})
}
