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
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	swarmResolverHeader = "OpenSandbox-Swarm-Resolver"
	SwarmRelayHeader    = "OpenSandbox-Swarm-Relay"
	SwarmRelayPort      = 32100
)

var swarmID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SwarmProvider resolves each request against the manager through the lifecycle server.
type SwarmProvider struct {
	resolver url.URL
	key      string
	client   *http.Client
}

func NewSwarmProvider(address, keyFile string) (*SwarmProvider, error) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("Swarm resolver URL must be a lifecycle server origin")
	}
	keyData, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("read Swarm resolver key: %w", err)
	}
	key := strings.TrimSpace(string(keyData))
	if !validSwarmCredential(key) {
		return nil, fmt.Errorf("Swarm resolver key must contain 64 lowercase hex characters")
	}

	u.Path = "/internal/swarm/resolve"
	u.RawPath = ""
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &SwarmProvider{
		resolver: *u, key: key,
		client: &http.Client{
			Timeout: 5 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (p *SwarmProvider) Start(context.Context) error { return nil }

func (p *SwarmProvider) ResolveEndpoint(ctx context.Context, target EndpointTarget) (*EndpointInfo, error) {
	if target.RouteKind != RouteKindLegacy || !swarmID.MatchString(target.SandboxID) ||
		target.Port < 1 || target.Port > 65535 {
		return nil, ErrSandboxNotFound
	}
	u := p.resolver
	u.RawQuery = url.Values{
		"sandbox_id": {target.SandboxID}, "port": {strconv.Itoa(target.Port)},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(swarmResolverHeader, p.key)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Swarm resolver request failed: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, ErrSandboxNotFound
	case http.StatusConflict:
		return nil, ErrSandboxNotReady
	default:
		return nil, fmt.Errorf("Swarm resolver returned HTTP %d", resp.StatusCode)
	}
	var result struct {
		URL         string `json:"url"`
		RelayToken  string `json:"relay_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode Swarm resolver response: %w", err)
	}
	if !validRelayURL(result.URL, target.Port) ||
		!validSwarmCredential(result.RelayToken) || !validSwarmCredential(result.AccessToken) {
		return nil, fmt.Errorf("invalid Swarm relay route")
	}
	headers := make(http.Header)
	headers.Set(SwarmRelayHeader, result.RelayToken)
	return &EndpointInfo{
		UpstreamURL: result.URL, SecureAccessToken: result.AccessToken, UpstreamHeaders: headers,
	}, nil
}

func validRelayURL(s string, targetPort int) bool {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.Port() != strconv.Itoa(SwarmRelayPort) ||
		u.Path != "/ports/"+strconv.Itoa(targetPort) || u.RawPath != "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	return err == nil && addr.Is4() && addr.IsGlobalUnicast()
}

func validSwarmCredential(s string) bool {
	decoded, err := hex.DecodeString(s)
	return err == nil && len(decoded) == 32 && s == strings.ToLower(s)
}

var _ Provider = (*SwarmProvider)(nil)
