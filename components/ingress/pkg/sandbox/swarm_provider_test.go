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

package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwarmProviderRequiresFreshAuthenticatedResolution(t *testing.T) {
	key := strings.Repeat("a", 64)
	keyFile := filepath.Join(t.TempDir(), "resolver.key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	target := EndpointTarget{SandboxID: "26f78417-4bbb-43d1-8539-e2acdbd277a5", Port: 44772}
	calls := 0
	resolver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/internal/swarm/resolve" || r.URL.Query().Get("sandbox_id") != target.SandboxID ||
			r.URL.Query().Get("port") != "44772" || r.Header.Get(swarmResolverHeader) != key {
			t.Errorf("invalid request: %s", r.URL)
		}
		if calls > 1 {
			w.WriteHeader(http.StatusConflict)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"url":          "http://172.18.1.10:32100/ports/44772",
			"access_token": strings.Repeat("b", 64),
			"relay_token":  strings.Repeat("c", 64),
		})
	}))
	t.Cleanup(resolver.Close)
	provider, err := NewSwarmProvider(resolver.URL, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	info, err := provider.ResolveEndpoint(context.Background(), target)
	if err != nil || !info.AccessVerificationRequired() ||
		info.UpstreamHeaders.Get(SwarmRelayHeader) != strings.Repeat("c", 64) {
		t.Fatalf("unexpected route result: route=%v, error=%v", info != nil, err)
	}
	if _, err = provider.ResolveEndpoint(context.Background(), target); !errors.Is(err, ErrSandboxNotReady) {
		t.Fatalf("expected fresh lookup to fail after task loss, got %v", err)
	}
}

func TestSwarmProviderRejectsMismatchedRelayTargets(t *testing.T) {
	for _, target := range []string{
		"http://169.254.169.254:32100/ports/44772",
		"http://127.0.0.1:32100/ports/44772",
		"http://172.18.1.10:32100/ports/80",
		"http://172.18.1.10:80/ports/44772",
		"http://user@172.18.1.10:32100/ports/44772",
	} {
		if validRelayURL(target, 44772) {
			t.Errorf("accepted relay route %s", target)
		}
	}
}
