// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
)

func TestInternalAPITLSConfig(t *testing.T) {
	cases := []struct {
		name     string
		protocol setting.Scheme
		localURL string
		local    bool
	}{
		// HTTPUnix always dials the unix socket (a local target), whatever LOCAL_ROOT_URL says
		{"unix socket", setting.HTTPUnix, "https://gitea.example.com/", true},
		{"localhost", setting.HTTP, "http://localhost:3000/", true},
		{"loopback ipv4", setting.HTTPS, "https://127.0.0.1:3000/", true},
		{"loopback ipv6", setting.HTTPS, "https://[::1]:3000/", true},
		{"unspecified ipv4", setting.HTTPS, "https://0.0.0.0:3000/", true},
		{"unspecified ipv6", setting.HTTPS, "https://[::]:3000/", true},
		// any other LOCAL_ROOT_URL is a real network hop and must be verified
		{"remote host", setting.HTTPS, "https://gitea.internal:443/", false},
		{"remote ip", setting.HTTPS, "https://10.0.0.5:3000/", false},
		// an unparseable LOCAL_ROOT_URL is a hard misconfiguration; fail closed to verification
		{"invalid url", setting.HTTPS, "://bad", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config := internalAPITLSConfig(c.protocol, c.localURL, "gitea.example.com")
			assert.Equal(t, c.local, config.InsecureSkipVerify)
			assert.Equal(t, util.Iif(c.local, "gitea.example.com", ""), config.ServerName)
		})
	}
}

func TestInternalRequestSendsTokenOverRemoteHTTP(t *testing.T) {
	var host string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			host = ip.String()
			break
		}
	}
	if host == "" {
		t.Skip("runner has no non-loopback IPv4 interface")
	}

	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port

	var receivedHeader string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeader = r.Header.Get("X-Gitea-Internal-Auth")
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()

	oldProtocol, oldLocalURL, oldToken, oldProxy := setting.Protocol, setting.LocalURL, setting.InternalToken, setting.LocalUseProxyProtocol
	setting.Protocol = setting.HTTP
	setting.LocalURL = "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
	setting.InternalToken = "audit-test-token"
	setting.LocalUseProxyProtocol = false
	defer func() {
		setting.Protocol, setting.LocalURL, setting.InternalToken, setting.LocalUseProxyProtocol = oldProtocol, oldLocalURL, oldToken, oldProxy
	}()

	resp, err := NewInternalRequest(context.Background(), setting.LocalURL+"dummy", http.MethodGet).Response()
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	assert.Equal(t, "Bearer audit-test-token", receivedHeader,
		"remote LOCAL_ROOT_URL over HTTP receives the bearer token without transport encryption")
}
