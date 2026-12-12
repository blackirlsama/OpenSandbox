// Copyright 2025 The OpenSandbox Authors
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

package swarmrelay

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/alibaba/opensandbox/ingress/pkg/sandbox"
)

func TestRelayPreservesPathAndNeverForwardsRelayCredentials(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(sandbox.SwarmRelayHeader) != "" ||
			r.URL.EscapedPath() != "/a%2Fb" || r.URL.RawQuery != "x=1" {
			t.Errorf("unexpected upstream request: %s", r.URL)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(upstream.Close)
	host, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	relay := relayHandler(host, "trusted", upstream.Client().Transport)
	for i, tc := range []struct {
		path   string
		token  string
		status int
	}{
		{"/ports/" + port + "/a%2Fb?x=1", "trusted", http.StatusOK},
		{"/ports/" + port + "/a%2Fb?x=1", "stale", http.StatusUnauthorized},
		{"/ports/65536/", "trusted", http.StatusBadRequest},
		{"/ports/0/", "trusted", http.StatusBadRequest},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.path, nil)
			req.Header.Set(sandbox.SwarmRelayHeader, tc.token)
			response := httptest.NewRecorder()
			relay.ServeHTTP(response, req)
			if response.Code != tc.status {
				t.Fatalf("status %d, want %d", response.Code, tc.status)
			}
		})
	}
}
