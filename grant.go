// SPDX-FileCopyrightText: 2026 big-kahuna-burger
// SPDX-License-Identifier: Apache-2.0

// Package wag implements an in-memory ES256 profile of draft-carleton-workload-authz-grant-02.
package wag

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	Draft     = "draft-carleton-workload-authz-grant-02"
	MediaType = "oauth-wag+jwt"
	GrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	Profile   = "urn:ietf:params:oauth:grant-profile:wag"
	TokenType = "urn:ietf:params:oauth:token-type:wag"
	Lifetime  = time.Minute
)

// Partition identifies the trusted workload provider. An empty claim and value
// mean that this issuer is dedicated to one partition.
type Partition struct{ Issuer, Claim, Value string }

func Identifier(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#")
}

func (p Partition) Valid() bool {
	if !Identifier(p.Issuer) {
		return false
	}
	switch p.Claim {
	case "":
		return p.Value == ""
	case "iss", "sub", "aud", "jti", "iat", "exp", "nbf", "scope", "nickname":
		return false
	}
	return p.Value != "" && utf8.ValidString(p.Claim) && utf8.ValidString(p.Value)
}

// ValidScope checks for printable ASCII tokens separated by single spaces (RFC 6749 §3.3).
func ValidScope(s string) bool {
	for _, part := range strings.Split(s, " ") {
		if part == "" {
			return false
		}
		for _, c := range part {
			if c < '!' || c > '~' || c == '"' || c == '\\' {
				return false
			}
		}
	}
	return true
}

// Sign takes a platform-authenticated, never-reassigned subject, not a user-supplied identity.
func Sign(p Partition, key *ecdsa.PrivateKey, subject, audience, scope, nickname string, now time.Time) (string, error) {
	if !p.Valid() || key == nil || key.Curve != elliptic.P256() || !Identifier(audience) {
		return "", errors.New("invalid issuer, signing key or audience")
	}
	if subject == "" || !utf8.ValidString(subject) || (scope != "" && !ValidScope(scope)) ||
		utf8.RuneCountInString(nickname) > 64 || !utf8.ValidString(nickname) {
		return "", errors.New("invalid issuer profile or workload binding")
	}
	claims := jwt.MapClaims{
		"iss": p.Issuer, "sub": subject, "aud": audience,
		"iat": now.Unix(), "exp": now.Add(Lifetime).Unix(), "jti": rand.Text(),
	}
	if scope != "" {
		claims["scope"] = scope
	}
	if nickname != "" {
		claims["nickname"] = nickname
	}
	if p.Claim != "" {
		claims[p.Claim] = p.Value
	}
	t := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	t.Header["typ"] = MediaType
	return t.SignedString(key)
}

type Registration struct {
	Partition
	Key   *ecdsa.PublicKey
	Scope string
}

type Principal struct {
	Partition
	Subject string
}
type Grant struct {
	Principal
	ID, Scope string
	Expires   time.Time
}

func (r Registration) matches(c jwt.MapClaims) bool {
	return c["iss"] == r.Issuer && (r.Claim == "" || c[r.Claim] == r.Value)
}

// Verify trusts only the supplied registration. It never resolves JWT-provided keys or URLs.
func Verify(raw string, r Registration, audience string, now time.Time) (Grant, error) {
	if !r.Valid() || r.Key == nil || r.Key.Curve != elliptic.P256() || !Identifier(audience) {
		return Grant{}, errors.New("§6.1 invalid trust configuration")
	}
	if len(raw) > 64<<10 {
		return Grant{}, errors.New("profile: assertion exceeds 64 KiB")
	}
	c := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(raw, c, func(*jwt.Token) (any, error) { return r.Key, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithStrictDecoding(),
		jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil {
		return Grant{}, errors.New("§6.1 signature, encoding or time validation failed")
	}
	typ, _ := token.Header["typ"].(string)
	if !strings.EqualFold(typ, MediaType) && !strings.EqualFold(typ, "application/"+MediaType) {
		return Grant{}, errors.New("§5.1 wrong JWT type")
	}
	if !r.matches(c) {
		return Grant{}, errors.New("§6.1 issuer or partition mismatch")
	}
	if c["aud"] != audience {
		return Grant{}, errors.New("§5.1 expected one authorization server audience")
	}
	sub, _ := c["sub"].(string)
	id, _ := c["jti"].(string)
	if sub == "" || id == "" {
		return Grant{}, errors.New("§5.1 missing workload or grant identifier")
	}
	issued, _ := c.GetIssuedAt()
	expires, _ := c.GetExpirationTime()
	if issued == nil || expires == nil {
		return Grant{}, errors.New("§5.1 missing timestamps")
	}
	if expires.Sub(issued.Time) > Lifetime {
		return Grant{}, errors.New("profile: assertion lifetime exceeds 60 seconds")
	}
	scope, _ := c["scope"].(string)
	if _, ok := c["scope"]; ok && !ValidScope(scope) {
		return Grant{}, errors.New("§5.1 invalid scope syntax")
	}
	if nickname, ok := c["nickname"]; ok {
		if _, ok := nickname.(string); !ok {
			return Grant{}, errors.New("§5.1 invalid nickname")
		}
	}
	return Grant{Principal{r.Partition, sub}, id, scope, expires.Time}, nil
}
