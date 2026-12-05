// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
)

func TestAuthInternalAcceptsValidTokenFromNonLoopbackClient(t *testing.T) {
	oldToken := setting.InternalToken
	setting.InternalToken = "audit-test-token"
	defer func() { setting.InternalToken = oldToken }()

	req := httptest.NewRequest(http.MethodPost, "/manager/shutdown", nil)
	req.RemoteAddr = "198.51.100.25:45000"
	req.Header.Set("X-Gitea-Internal-Auth", "Bearer audit-test-token")

	called := false
	resp := httptest.NewRecorder()
	authInternal(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(resp, req)

	assert.True(t, called, "a valid internal token is accepted without checking the client's source address")
	assert.Equal(t, http.StatusNoContent, resp.Code)
}
