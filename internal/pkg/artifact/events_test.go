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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"k8s.io/client-go/tools/events"

	artifactv1alpha1 "github.com/falcosecurity/falco-operator/api/artifact/v1alpha1"
)

func TestRecordWarning_TruncatesALongNote(t *testing.T) {
	recorder := events.NewFakeRecorder(1)

	RecordWarning(recorder, &artifactv1alpha1.Plugin{}, "Reason", "failed: %s", strings.Repeat("%d", 1000))

	got := <-recorder.Events
	note := strings.TrimPrefix(got, "Warning Reason ")
	assert.Len(t, note, maxEventNoteLength)
	assert.True(t, strings.HasPrefix(note, "failed: %d%d"), "got %q", note[:20])
}
