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
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alibaba/opensandbox/ingress/pkg/sandbox"
)

// Run serves one fixed sandbox IP from the relay's trusted bridge interface.
func Run(args []string) error {
	flags := flag.NewFlagSet("swarm-relay", flag.ContinueOnError)
	managementSubnet := flags.String("management-subnet", "", "trusted bridge IPv4 subnet")
	sandboxSubnet := flags.String("sandbox-subnet", "", "sandbox overlay IPv4 subnet")
	targetIP := flags.String("target", "", "bound sandbox task IPv4 address")
	listenPort := flags.Int("port", sandbox.SwarmRelayPort, "relay HTTP port")
	if err := flags.Parse(args); err != nil {
		return err
	}

	token := os.Getenv("OPENSANDBOX_SWARM_RELAY_TOKEN")
	if decoded, err := hex.DecodeString(token); err != nil || len(decoded) != 32 {
		return errors.New("Swarm relay requires a 256-bit relay token")
	}
	management, managementErr := netip.ParsePrefix(*managementSubnet)
	overlay, overlayErr := netip.ParsePrefix(*sandboxSubnet)
	target, targetErr := netip.ParseAddr(*targetIP)
	if managementErr != nil || overlayErr != nil || targetErr != nil ||
		!management.Addr().Is4() || !overlay.Addr().Is4() || !target.Is4() ||
		management.Overlaps(overlay) || !overlay.Contains(target) || !target.IsGlobalUnicast() {
		return errors.New("Swarm relay requires distinct IPv4 subnets and a unicast overlay target")
	}

	managementIP, err := localAddress(management)
	if err != nil {
		return err
	}
	overlayIP, err := localAddress(overlay)
	if err != nil {
		return err
	}
	if target == overlayIP {
		return errors.New("Swarm relay target overlaps its own address")
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(overlayIP.AsSlice())}, Timeout: 5 * time.Second}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialer.DialContext
	server := http.Server{
		Addr:              net.JoinHostPort(managementIP.String(), strconv.Itoa(*listenPort)),
		Handler:           relayHandler(target.String(), token, transport),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       time.Minute,
	}
	return server.ListenAndServe()
}

func localAddress(network netip.Prefix) (netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var result netip.Addr
	for _, address := range addrs {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil || !network.Contains(prefix.Addr()) {
			continue
		}
		if result.IsValid() {
			return netip.Addr{}, fmt.Errorf("multiple local addresses in Swarm relay subnet %s", network)
		}
		result = prefix.Addr()
	}
	if !result.IsValid() {
		return netip.Addr{}, fmt.Errorf("no local address in Swarm relay subnet %s", network)
	}
	return result, nil
}

func relayHandler(host, token string, transport http.RoundTripper) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.Out.URL.Scheme = "http"
			request.Out.URL.Host = request.In.URL.Host
			request.Out.Host = request.In.URL.Host
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "Sandbox upstream unavailable", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values(sandbox.SwarmRelayHeader)
		if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte(token)) != 1 {
			http.Error(w, "Unauthorized relay request", http.StatusUnauthorized)
			return
		}
		prefix, ok := strings.CutPrefix(r.URL.EscapedPath(), "/ports/")
		portString, suffix, _ := strings.Cut(prefix, "/")
		port, err := strconv.Atoi(portString)
		if !ok || err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portString {
			http.Error(w, "Invalid relay port", http.StatusBadRequest)
			return
		}
		rawPath := "/" + suffix
		path, err := url.PathUnescape(rawPath)
		if err != nil {
			http.Error(w, "Invalid relay path", http.StatusBadRequest)
			return
		}
		r.URL.Path, r.URL.RawPath = path, rawPath
		r.URL.Host = net.JoinHostPort(host, portString)
		r.Header.Del(sandbox.SwarmRelayHeader)
		proxy.ServeHTTP(w, r)
	})
}
