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
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// reloadControlURL is the reload endpoint of Falco's reload_control listener. The host is a
// placeholder: the connection always goes to the Unix socket.
const reloadControlURL = "http://falco/reload"

const (
	reloadControlRequestTimeout = 5 * time.Second
	reloadControlPollInterval   = 500 * time.Millisecond
)

// errReloadRejected reports that Falco validated the files on disk and refused to load them.
// Asking again cannot succeed until the files change.
var errReloadRejected = errors.New("falco rejected the configuration")

// reloadStatus is the body of Falco's GET and POST /reload responses. A POST reports only the
// instance and the started generation, as the baseline of the request.
type reloadStatus struct {
	InstanceID         string `json:"instance_id"`
	StartedGeneration  uint64 `json:"started_generation"`
	AppliedGeneration  uint64 `json:"applied_generation"`
	RejectedGeneration uint64 `json:"rejected_generation"`
}

// reloadControlClient asks Falco to reload through the Unix socket of its reload_control
// listener (Falco 0.45.0 and later) and observes the outcome on the same socket.
type reloadControlClient struct {
	httpClient   *http.Client
	pollInterval time.Duration
}

// newReloadControlClient returns a client for the reload_control listener at socketPath.
func newReloadControlClient(socketPath string) *reloadControlClient {
	return &reloadControlClient{
		httpClient: &http.Client{
			Timeout: reloadControlRequestTimeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
				},
				// Falco serves one request per connection and recreates the listener on reload.
				DisableKeepAlives: true,
			},
		},
		pollInterval: reloadControlPollInterval,
	}
}

// request asks Falco to reload and returns its answer, the baseline await needs.
func (c *reloadControlClient) request(ctx context.Context) (*reloadStatus, error) {
	return c.do(ctx, http.MethodPost, http.StatusAccepted)
}

// await blocks until Falco reports the outcome of the request that baseline answered: nil once a
// run started after it is applied, errReloadRejected when Falco refuses the files on disk, and
// ctx's error when ctx ends first. In that last case the request still stands and can be awaited
// again: asking anew would only restart a Falco that is busy loading the files. A Falco that
// restarts meanwhile needs no new request either: the new process loads the files on disk, so
// the reload is over once it has applied its configuration.
func (c *reloadControlClient) await(ctx context.Context, baseline *reloadStatus) error {
	for {
		// The listener goes away while Falco reloads, so a failed read is not an outcome.
		if status, err := c.do(ctx, http.MethodGet, http.StatusOK); err == nil {
			switch {
			case status.InstanceID != baseline.InstanceID:
				// Another Falco process: its generations start over, so the baseline no longer
				// applies. It has rejected nothing, since it only runs if its files loaded.
				if status.AppliedGeneration > 0 {
					return nil
				}
			// Falco advances the applied generation once every event source of the new run has
			// started, which is the outcome asked for. Its ready flag is not required: it drops
			// again as soon as one source ends on its own, possibly before it is ever read here.
			case status.AppliedGeneration > max(baseline.StartedGeneration, status.RejectedGeneration):
				return nil
			case status.RejectedGeneration > baseline.StartedGeneration:
				return errReloadRejected
			}
		}

		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for falco to apply the reload: %w", ctx.Err())
		case <-time.After(c.pollInterval):
		}
	}
}

// do sends one bodiless request to the reload endpoint and decodes the status it answers with.
func (c *reloadControlClient) do(ctx context.Context, method string, wantStatus int) (*reloadStatus, error) {
	req, err := http.NewRequestWithContext(ctx, method, reloadControlURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build %s /reload request: %w", method, err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s /reload: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, fmt.Errorf("read %s /reload response: %w", method, err)
	}
	if resp.StatusCode != wantStatus {
		return nil, fmt.Errorf("%s /reload returned %d: %s", method, resp.StatusCode, body)
	}

	status := &reloadStatus{}
	if err := json.Unmarshal(body, status); err != nil {
		return nil, fmt.Errorf("parse %s /reload response: %w", method, err)
	}
	return status, nil
}
