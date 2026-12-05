// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/setting"
)

// TestInternalBearerTokenCapturedOverRemotePlainHTTP exercises the vulnerable
// NewInternalRequest implementation against a listener reached through the
// runner's non-loopback interface. The workflow additionally captures the TCP
// packets with tcpdump to prove the header is visible on the wire.
func TestInternalBearerTokenCapturedOverRemotePlainHTTP(t *testing.T) {
	var nonLoopbackIP string
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				nonLoopbackIP = ip.String()
				break
			}
		}
		if nonLoopbackIP != "" {
			break
		}
	}
	if nonLoopbackIP == "" {
		t.Fatal("runner has no non-loopback IPv4 interface; cannot perform remote-interface proof")
	}

	const port = 38473
	listener, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("listen on non-loopback interface: %v", err)
	}
	defer listener.Close()

	const token = "audit-network-capture-token"
	received := make(chan *http.Request, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	oldProtocol, oldLocalURL, oldToken := setting.Protocol, setting.LocalURL, setting.InternalToken
	oldProxyProtocol, oldDomain := setting.LocalUseProxyProtocol, setting.AppDomain
	setting.Protocol = setting.HTTP
	setting.LocalURL = fmt.Sprintf("http://%s:%d/", nonLoopbackIP, port)
	setting.InternalToken = token
	setting.LocalUseProxyProtocol = false
	setting.AppDomain = "gitea.audit.invalid"
	defer func() {
		setting.Protocol, setting.LocalURL, setting.InternalToken = oldProtocol, oldLocalURL, oldToken
		setting.LocalUseProxyProtocol, setting.AppDomain = oldProxyProtocol, oldDomain
	}()

	resp, err := NewInternalRequest(context.Background(), setting.LocalURL+"internal-proof", http.MethodGet).Response()
	if err != nil {
		t.Fatalf("internal HTTP request failed: %v", err)
	}
	_ = resp.Body.Close()

	select {
	case req := <-received:
		if req.TLS != nil {
			t.Fatal("expected plaintext HTTP, but the request used TLS")
		}
		want := "Bearer " + token
		if got := req.Header.Get("X-Gitea-Internal-Auth"); got != want {
			t.Fatalf("captured internal auth header = %q, want %q", got, want)
		}
		if !strings.Contains(req.RemoteAddr, ":") {
			t.Fatalf("unexpected peer address: %q", req.RemoteAddr)
		}
		t.Logf("CAPTURE_PROOF interface_ip=%s remote_addr=%s tls=false header=%q", nonLoopbackIP, req.RemoteAddr, req.Header.Get("X-Gitea-Internal-Auth"))
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for HTTP request at non-loopback listener")
	}
}
