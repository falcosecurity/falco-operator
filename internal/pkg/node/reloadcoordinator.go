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
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/falcosecurity/falco-operator/internal/pkg/compat"
)

// defaultReloadRetryInterval is the delay before retrying a reload that could not be requested: a
// failed PID-find or kill attempt with SIGHUP, an unreachable reload control socket otherwise.
const defaultReloadRetryInterval = 5 * time.Second

// defaultReloadControlTimeout is how long Falco has to apply or reject a reload requested through
// its reload control socket before that is reported. The request is not repeated then.
const defaultReloadControlTimeout = time.Minute

// defaultReloadFailureGrace is how long reloads through the reload control socket may fail before
// that is reported: longer than Falco takes to start and open its listener.
const defaultReloadFailureGrace = time.Minute

// defaultReloadSlowRetryInterval is how often a reload is retried once it is reported as failing.
const defaultReloadSlowRetryInterval = time.Minute

// DefaultReloadCooldown is the minimum pause after SIGHUP before checking HTTP availability
// or sending a follow-up signal. It limits repeated signals; it does not confirm a completed reload.
const DefaultReloadCooldown = 5 * time.Second

// defaultWaitForReadyTimeout is the maximum time to wait for Falco to become ready after a
// SIGHUP before giving up and continuing the loop. This prevents the coordinator from stalling
// indefinitely if Falco crashes (OOM kill, reload bug) and never recovers: after the timeout the
// coordinator logs a warning and re-enters the main loop so any queued write can be processed.
const defaultWaitForReadyTimeout = 5 * time.Minute

// processFinder locates a running process by name.
type processFinder interface {
	FindPID(name string) (int, error)
}

// osProcessFinder implements processFinder using the Linux /proc filesystem. Requires the sidecar and
// Falco to share a PID namespace (shareProcessNamespace: true on the Pod spec).
type osProcessFinder struct {
	// procPath overrides the /proc root; empty means /proc. Set by tests only.
	procPath string
}

// FindPID scans /proc/[0-9]+/comm for a process whose name matches name (trimmed of whitespace).
// Returns an error when no match is found or /proc cannot be read.
func (f *osProcessFinder) FindPID(name string) (int, error) {
	root := f.procPath
	if root == "" {
		root = "/proc"
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0, fmt.Errorf("read /proc: %w", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue // not a numeric directory
		}
		commBytes, err := os.ReadFile(fmt.Sprintf("%s/%d/comm", root, pid))
		if err != nil {
			continue // process may have exited
		}
		if strings.TrimSpace(string(commBytes)) == name {
			return pid, nil
		}
	}
	return 0, fmt.Errorf("process %q not found in /proc", name)
}

// reloadCoordinator asks Falco to reload after all pending writes have landed on disk, then waits
// for Falco to come back up before processing the next reload request.
//
// With a reload control socket (Falco 0.45.0 and later) it requests the reload through Falco's
// reload_control listener, which also reports whether the reload was applied or rejected, and
// needs no shared PID namespace. Without one it sends SIGHUP to the Falco process, as described
// below.
//
// It coordinates operator-controlled reloads on top of Falco's own inotify-based file watching
// (watch_config_files: true), requesting a follow-up reload for writes made while Falco's
// filesystem watches are being re-registered.
//
// Any number of concurrent notifyWrite() calls collapse into at most one pending reload signal:
// the buffered pending channel has capacity 1. Writes that arrive while a reload is in flight are
// already on disk by the time the coordinator fires the follow-up SIGHUP after WaitAndFetch
// returns. HTTP availability alone does not confirm that the requested configuration was applied.
// A cooldown after each successful signal delays both HTTP checks and follow-up signals.
//
// On FindPID or kill failure the coordinator arms a retry timer (retryInterval) so a reload is
// never permanently deferred if no new write ever arrives.
//
// reloadCoordinator implements manager.Runnable.
type reloadCoordinator struct {
	pending       chan struct{}
	falcoURL      string
	procFinder    processFinder
	killFn        func(pid int, sig syscall.Signal) error
	retryInterval time.Duration
	cooldown      time.Duration
	waitTimeout   time.Duration // max time to wait for Falco to become ready after a SIGHUP
	// control requests reloads through Falco's reload_control socket. Nil means SIGHUP.
	control *reloadControlClient
	// onUnsupported is called, with the version Falco reports, each time a reload through control
	// fails and that Falco is too old to have the reload_control listener: on every request and at
	// slowRetryInterval. Nil reports nothing.
	onUnsupported func(ctx context.Context, falcoVersion string)
	// reloadTimeout is how long Falco has to apply or reject a reload requested through control.
	// It is what a Falco that accepts a request and then stops answering costs before that is
	// reported, so it is much shorter than waitTimeout: Falco answers within seconds. The
	// request is then awaited again, not repeated, until a write asks for a new one.
	reloadTimeout time.Duration
	// failureGrace is how long reloads through control may fail before the failure is reported and
	// retried at slowRetryInterval instead of retryInterval. Until then a Falco that is still
	// starting explains it: its listener is not up yet.
	failureGrace      time.Duration
	slowRetryInterval time.Duration
	// onFailed is called, with the last error, each time a reload through control fails once
	// failureGrace has passed. Nil reports nothing.
	onFailed func(ctx context.Context, err error)
	// onRejected is called each time Falco refuses the files on disk when asked to reload through
	// control. Nil reports nothing.
	onRejected func(ctx context.Context)
}

// newReloadCoordinator returns a reloadCoordinator that reloads Falco through the reload_control
// socket at controlSocket. When controlSocket is empty it sends SIGHUP to the process named
// "falco" and waits for falcoURL's /versions endpoint to become available.
func newReloadCoordinator(falcoURL, controlSocket string) *reloadCoordinator {
	var control *reloadControlClient
	if controlSocket != "" {
		control = newReloadControlClient(controlSocket)
	}
	return &reloadCoordinator{
		control:       control,
		pending:       make(chan struct{}, 1),
		falcoURL:      falcoURL,
		procFinder:    &osProcessFinder{},
		killFn:        syscall.Kill,
		retryInterval: defaultReloadRetryInterval,
		cooldown:      DefaultReloadCooldown,
		waitTimeout:   defaultWaitForReadyTimeout,

		reloadTimeout:     defaultReloadControlTimeout,
		failureGrace:      defaultReloadFailureGrace,
		slowRetryInterval: defaultReloadSlowRetryInterval,
	}
}

// falcoWithoutReloadControl returns the version Falco reports when that version is too old to
// have the reload_control listener, and "" when it is recent enough or cannot be told.
func (rc *reloadCoordinator) falcoWithoutReloadControl(ctx context.Context) string {
	versions, err := compat.NewHTTPVersionsFetcher(rc.falcoURL).Fetch(ctx)
	if err != nil {
		return ""
	}
	falcoVersion := versions.All()[compat.CapabilityFalcoVersion]
	if !compat.IsSemver(falcoVersion) || compat.FalcoHasReloadControl(falcoVersion) {
		return ""
	}
	return falcoVersion
}

// withCooldown sets the positive pause after a successful SIGHUP. Call before Start. It is not used
// with a reload control socket, where Falco's answer says when the reload is over.
func (rc *reloadCoordinator) withCooldown(cooldown time.Duration) *reloadCoordinator {
	rc.cooldown = cooldown
	return rc
}

// notifyWrite signals that at least one file has been written to disk and Falco should reload.
// It is safe to call from multiple goroutines concurrently. If a request is already pending,
// the call is a no-op. Writes during the wait queue a follow-up signal.
func (rc *reloadCoordinator) notifyWrite() {
	select {
	case rc.pending <- struct{}{}:
	default:
	}
}

// NeedLeaderElection reports that the reloadCoordinator runs on every pod, not just the leader:
// it asks the Falco it shares a pod with to reload, which no other replica can do for it.
func (rc *reloadCoordinator) NeedLeaderElection() bool { return false }

// Start implements manager.Runnable. It blocks until ctx is canceled, reloading Falco whenever a
// write is pending. With control it requests the reload through the socket and waits for Falco's
// answer. Otherwise it sends SIGHUP and waits for Falco to become ready before the next one.
func (rc *reloadCoordinator) Start(ctx context.Context) error {
	if rc.cooldown <= 0 {
		return fmt.Errorf("reload cooldown must be positive, got %s", rc.cooldown)
	}
	logger := ctrllog.FromContext(ctx)

	var (
		retryTimer *time.Timer
		retryC     <-chan time.Time
	)
	armRetry := func(delay time.Duration) {
		retryTimer = time.NewTimer(delay)
		retryC = retryTimer.C
	}
	// failingSince is when the first of the reloads through control that have failed in a row was
	// requested. Zero when the last one got an answer.
	var failingSince time.Time
	// awaited is the answer to a request through control whose outcome Falco has not reported
	// within reloadTimeout. It is awaited again, since a second request would restart a Falco
	// that is loading the files, until a write makes a new request necessary.
	var awaited *reloadStatus
	stopRetry := func() {
		if retryTimer != nil {
			retryTimer.Stop()
			retryTimer = nil
		}
		retryC = nil
	}

	for {
		select {
		case <-ctx.Done():
			stopRetry()
			return nil
		case <-rc.pending:
			stopRetry() // new write supersedes any pending retry timer
			awaited = nil
		case <-retryC:
			// timer fired; nil out so a nil channel blocks in the next iteration
			retryTimer = nil
			retryC = nil
		}

		if rc.control != nil {
			requestedAt := time.Now()
			reloadCtx, reloadCancel := context.WithTimeout(ctx, rc.reloadTimeout)
			var err error
			if awaited == nil {
				logger.Info("Requesting a Falco reload through the reload control socket")
				awaited, err = rc.control.request(reloadCtx)
			} else {
				logger.Info("Waiting again for Falco to answer the reload requested earlier")
			}
			if err == nil {
				if err = rc.control.await(reloadCtx, awaited); err == nil || errors.Is(err, errReloadRejected) {
					awaited = nil
				}
			}
			reloadCancel()
			switch {
			case ctx.Err() != nil:
				stopRetry()
				return nil //nolint:nilerr // manager.Runnable must return nil on context cancellation, not the ctx error
			case errors.Is(err, errReloadRejected):
				failingSince = time.Time{}
				logger.Error(err, "Falco kept its previous configuration; not retrying until a file changes or the periodic verification asks again")
				if rc.onRejected != nil {
					rc.onRejected(ctx)
				}
			case err != nil:
				if falcoVersion := rc.falcoWithoutReloadControl(ctx); falcoVersion != "" {
					// SIGHUP is not an option: the pod was built for the socket and may not share
					// a PID namespace. It is checked and reported again at the slow pace, so the
					// report does not depend on the ArtifactNode existing the first time.
					logger.Error(err, "Falco has no reload control socket; artifact changes are left to its own file watcher. "+
						"Declare the version of the Falco image in spec.version of the Falco instance",
						"falcoVersion", falcoVersion, "minVersion", compat.ReloadControlMinFalcoVersion)
					failingSince = time.Time{}
					if rc.onUnsupported != nil {
						rc.onUnsupported(ctx, falcoVersion)
					}
					armRetry(rc.slowRetryInterval)
					continue
				}
				if failingSince.IsZero() {
					failingSince = requestedAt
				}
				retryIn := rc.retryInterval
				if time.Since(failingSince) >= rc.failureGrace {
					// Not a Falco that is starting: retrying often only repeats the failure.
					retryIn = rc.slowRetryInterval
					if rc.onFailed != nil {
						rc.onFailed(ctx, err)
					}
				}
				logger.Error(err, "failed to reload Falco; will retry", "retryIn", retryIn, "failingSince", failingSince)
				armRetry(retryIn)
			default:
				failingSince = time.Time{}
				logger.Info("Falco applied the reload")
			}
			continue
		}

		pid, err := rc.procFinder.FindPID("falco")
		if err != nil {
			logger.Error(err, "failed to find Falco PID; will retry", "retryIn", rc.retryInterval)
			armRetry(rc.retryInterval)
			continue
		}

		logger.Info("Sending SIGHUP to Falco", "pid", pid)
		if err := rc.killFn(pid, syscall.SIGHUP); err != nil {
			logger.Error(err, "failed to send SIGHUP to Falco; will retry", "pid", pid, "retryIn", rc.retryInterval)
			armRetry(rc.retryInterval)
			continue
		}

		// The endpoint may still serve the old run immediately after SIGHUP.
		// Keep pending writes queued without shortening or extending the cooldown.
		cooldown := time.NewTimer(rc.cooldown)
		select {
		case <-ctx.Done():
			cooldown.Stop()
			stopRetry()
			return nil
		case <-cooldown.C:
		}

		// Wait for Falco's HTTP endpoint to become available. Any writes that arrived
		// during this wait remain queued for a follow-up signal.
		logger.V(1).Info("Waiting for Falco's HTTP endpoint after SIGHUP cooldown")
		waitCtx, waitCancel := context.WithTimeout(ctx, rc.waitTimeout)
		_, waitErr := compat.WaitAndFetch(waitCtx, rc.falcoURL)
		waitCancel()
		if ctx.Err() != nil {
			stopRetry()
			return nil //nolint:nilerr // manager.Runnable must return nil on context cancellation, not the ctx error
		}
		if waitErr != nil {
			logger.Error(waitErr, "timed out waiting for Falco to become ready after SIGHUP; re-entering loop", "timeout", rc.waitTimeout)
			continue
		}
		logger.Info("Falco's HTTP endpoint is available after SIGHUP")
	}
}
