// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

package wag

import (
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type replayKey struct {
	Partition
	id string
}
type Access struct {
	Principal
	Scope   string
	Expires time.Time
}

// Server is a single-resource, in-memory reference authorization server.
type Server struct {
	issuer, resource string
	registrations    []Registration
	mu               sync.Mutex
	used             map[replayKey]time.Time
	tokens           map[string]Access
}

func NewServer(issuer, resource string, registrations ...Registration) (*Server, error) {
	if !Identifier(issuer) || !Identifier(resource) || len(registrations) == 0 {
		return nil, errors.New("expected HTTPS server, resource and at least one registration")
	}
	for i, r := range registrations {
		if !r.Valid() || r.Key == nil || r.Key.Curve != elliptic.P256() || !ValidScope(r.Scope) {
			return nil, errors.New("invalid registration")
		}
		for _, other := range registrations[:i] {
			if r.Issuer == other.Issuer && (r.Claim != other.Claim || r.Value == other.Value || !r.Key.Equal(other.Key)) {
				return nil, errors.New("§6.1 ambiguous partition or inconsistent issuer key")
			}
			if r.Issuer != other.Issuer && r.Key.Equal(other.Key) {
				return nil, errors.New("profile: use distinct signing keys for different issuers")
			}
		}
	}
	return &Server{
		issuer: issuer, resource: resource, registrations: slices.Clone(registrations),
		used: make(map[replayKey]time.Time), tokens: make(map[string]Access),
	}, nil
}

// Resolve is for the co-located resource server. Tokens are opaque and resource-bound.
func (s *Server) Resolve(token, resource string) (Access, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.tokens[token]
	if !ok || resource != s.resource || !time.Now().Before(a.Expires) {
		return Access{}, false
	}
	return a, true
}

func (s *Server) issue(g Grant, scope string) (string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.used {
		if !now.Before(exp) {
			delete(s.used, k)
		}
	}
	for k, a := range s.tokens {
		if !now.Before(a.Expires) {
			delete(s.tokens, k)
		}
	}
	k := replayKey{g.Partition, g.ID}
	if _, ok := s.used[k]; ok || !now.Before(g.Expires) {
		return "", 0
	}
	token := rand.Text()
	s.used[k] = g.Expires
	s.tokens[token] = Access{g.Principal, scope, g.Expires}
	return token, g.Expires.Unix() - now.Unix()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	reply := func(body any) {
		if err := json.NewEncoder(w).Encode(body); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
	if r.Method == "GET" && r.URL.Path == "/.well-known/oauth-authorization-server" {
		reply(map[string]any{
			"issuer": s.issuer, "token_endpoint": strings.TrimSuffix(s.issuer, "/") + "/token",
			"grant_types_supported":                  []string{GrantType},
			"authorization_grant_profiles_supported": []string{Profile},
		})
		return
	}
	if r.Method != "POST" || r.URL.Path != "/token" {
		w.WriteHeader(404)
		return
	}
	reject := func(code, description string) {
		w.WriteHeader(400)
		reply(map[string]string{"error": code, "error_description": description})
	}
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if media != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		reject("invalid_request", "Platform: send form data")
		return
	}
	f := r.PostForm
	for _, values := range f {
		if len(values) != 1 {
			reject("invalid_request", "Platform: remove duplicate parameters")
			return
		}
	}
	if f.Get("grant_type") == "" || f.Get("assertion") == "" {
		reject("invalid_request", "Platform: supply grant type and assertion")
		return
	}
	if f.Get("grant_type") != GrantType {
		reject("unsupported_grant_type", "Platform: use the JWT bearer grant")
		return
	}
	if f.Has("scope") && !ValidScope(f.Get("scope")) {
		reject("invalid_scope", "Platform: check scope syntax")
		return
	}
	raw := f.Get("assertion")
	// Unverified claims only select a pinned registration, never authority or keys from the JWT.
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, claims); err != nil {
		reject("invalid_grant", "Platform: check the assertion")
		return
	}
	for _, reg := range s.registrations {
		if !reg.matches(claims) {
			continue
		}
		g, err := Verify(raw, reg, s.issuer, time.Now())
		if err != nil {
			reject("invalid_grant", "Platform: check the assertion")
			return
		}
		if f.Get("resource") != s.resource {
			reject("invalid_target", "Administrator: check the resource policy")
			return
		}
		var allowed []string
		asserted, requested := strings.Fields(g.Scope), strings.Fields(f.Get("scope"))
		for _, scope := range strings.Fields(reg.Scope) {
			if (len(asserted) == 0 || slices.Contains(asserted, scope)) && (len(requested) == 0 || slices.Contains(requested, scope)) {
				allowed = append(allowed, scope)
			}
		}
		if len(allowed) == 0 {
			reject("invalid_scope", "Administrator: check the scope policy")
			return
		}
		scope := strings.Join(allowed, " ")
		token, ttl := s.issue(g, scope)
		if token == "" {
			reject("invalid_grant", "Platform: obtain a fresh assertion")
			return
		}
		reply(map[string]any{"access_token": token, "token_type": "Bearer", "scope": scope, "expires_in": ttl})
		return
	}
	reject("invalid_grant", "Administrator: check the provider registration")
}
