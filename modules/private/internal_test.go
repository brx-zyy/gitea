// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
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
		// remote TLS connections must verify the server certificate
		{"remote host", setting.HTTPS, "https://gitea.internal:443/", false},
		{"remote ip", setting.HTTPS, "https://10.0.0.5:3000/", false},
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

func TestInternalAPIConnectionRequiresTLSForRemoteHosts(t *testing.T) {
	cases := []struct {
		name     string
		protocol setting.Scheme
		localURL string
		secure   bool
	}{
		{"local HTTP localhost", setting.HTTP, "http://localhost:3000/", true},
		{"local HTTP loopback", setting.HTTP, "http://127.0.0.1:3000/", true},
		{"local unix socket", setting.HTTPUnix, "http://unix/", true},
		{"remote HTTPS hostname", setting.HTTP, "https://gitea.internal/", true},
		{"remote HTTPS IP", setting.HTTPS, "https://10.0.0.5:3000/", true},
		{"remote HTTP hostname", setting.HTTP, "http://gitea.internal/", false},
		{"remote HTTP IP", setting.HTTP, "http://10.0.0.5:3000/", false},
		{"invalid URL", setting.HTTP, "://bad", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.secure, internalAPIConnectionIsSecure(c.protocol, c.localURL))
		})
	}
}
