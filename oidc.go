package main

import (
	"context"
	"crypto/rand"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookieName = "tmpshare_session"
	loginCookieName   = "tmpshare_oidc_login"
	loginCookieMaxAge = 10 * time.Minute
)

type session struct {
	subject   string
	user      string
	admin     bool
	idToken   string
	expiresAt time.Time
}

type claimRule struct {
	claim  string
	values []string
}

func envClaimRule(prefix string) claimRule {
	rule := claimRule{claim: envOr(prefix+"_CLAIM", "groups")}
	for v := range strings.SplitSeq(os.Getenv(prefix+"_VALUES"), ",") {
		if v = strings.TrimSpace(v); v != "" {
			rule.values = append(rule.values, v)
		}
	}
	return rule
}

func (c claimRule) matches(claims map[string]any) bool {
	return slices.ContainsFunc(claimValues(claims, c.claim), func(v string) bool {
		return slices.Contains(c.values, v)
	})
}

type oidcAuth struct {
	issuer       string
	clientID     string
	clientSecret string
	scopes       []string
	admins       claimRule
	users        claimRule
	sessionTTL   time.Duration
	redirectURL  string
	secure       bool
	discoveryCtx context.Context
	httpClient   *http.Client

	providerMu         sync.Mutex
	provider           *oidc.Provider
	endSessionEndpoint string

	sessionsMu sync.Mutex
	sessions   map[string]session
}

func newOIDCAuth(issuer string) (*oidcAuth, error) {
	clientID := os.Getenv("OIDC_CLIENT_ID")
	if clientID == "" {
		return nil, errors.New("OIDC_CLIENT_ID is required")
	}
	admins, users := envClaimRule("OIDC_ADMIN"), envClaimRule("OIDC_USER")
	if len(admins.values) == 0 && len(users.values) == 0 {
		return nil, errors.New("OIDC_ADMIN_VALUES or OIDC_USER_VALUES is required")
	}
	scopes := strings.Fields(envOr("OIDC_SCOPES", "openid profile email"))
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	ttl, err := time.ParseDuration(envOr("OIDC_SESSION_TTL", "12h"))
	if err != nil || ttl <= 0 {
		return nil, errors.New("invalid OIDC_SESSION_TTL")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	return &oidcAuth{
		issuer:       issuer,
		clientID:     clientID,
		clientSecret: os.Getenv("OIDC_CLIENT_SECRET"),
		scopes:       scopes,
		admins:       admins,
		users:        users,
		sessionTTL:   ttl,
		redirectURL:  baseURL + "/oidc/callback",
		secure:       strings.HasPrefix(baseURL, "https://"),
		discoveryCtx: oidc.ClientContext(context.Background(), client),
		httpClient:   client,
		sessions:     map[string]session{},
	}, nil
}

func (o *oidcAuth) discover() (*oidc.Provider, error) {
	o.providerMu.Lock()
	defer o.providerMu.Unlock()
	if o.provider != nil {
		return o.provider, nil
	}
	p, err := oidc.NewProvider(o.discoveryCtx, o.issuer)
	if err != nil {
		return nil, err
	}
	var metadata struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	if err := p.Claims(&metadata); err != nil {
		return nil, err
	}
	o.provider, o.endSessionEndpoint = p, metadata.EndSessionEndpoint
	return p, nil
}

func (o *oidcAuth) oauth2Config(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     o.clientID,
		ClientSecret: o.clientSecret,
		Endpoint:     p.Endpoint(),
		RedirectURL:  o.redirectURL,
		Scopes:       o.scopes,
	}
}

func (o *oidcAuth) login(w http.ResponseWriter, r *http.Request) {
	p, err := o.discover()
	if err != nil {
		log.Printf("oidc discovery: %v", err)
		http.Error(w, "identity provider unavailable", http.StatusBadGateway)
		return
	}
	state, nonce, verifier := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	loginState := url.Values{"state": {state}, "nonce": {nonce}, "verifier": {verifier}}
	if next := r.URL.Query().Get("next"); localPath(next) {
		loginState.Set("next", next)
	}
	o.setCookie(w, loginCookieName, loginState.Encode(), "/oidc/", loginCookieMaxAge)
	authURL := o.oauth2Config(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	http.Redirect(w, r, authURL, http.StatusFound)
}

func localPath(s string) bool {
	return strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(s, "/\\")
}

func (o *oidcAuth) callback(w http.ResponseWriter, r *http.Request) {
	s, next, err := o.completeLogin(r)
	o.clearCookie(w, loginCookieName, "/oidc/")
	var forbidden *forbiddenUserError
	switch {
	case errors.As(err, &forbidden):
		log.Printf("oidc login refused for %s: matches neither OIDC_ADMIN_VALUES nor OIDC_USER_VALUES", sanitizeLog(forbidden.user))
		target := "/?login_error=forbidden"
		if u := o.endSessionURL(forbidden.idToken, "forbidden"); u != "" {
			target = u
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	case err != nil:
		log.Printf("oidc login failed: %s", sanitizeLog(err.Error()))
		http.Redirect(w, r, "/?login_error=failed", http.StatusSeeOther)
		return
	}

	id := rand.Text()
	s.expiresAt = time.Now().Add(o.sessionTTL)
	o.sessionsMu.Lock()
	o.sessions[id] = s
	o.sessionsMu.Unlock()
	o.setCookie(w, sessionCookieName, id, "/", o.sessionTTL)
	log.Printf("oidc login: %s admin=%v", sanitizeLog(s.user), s.admin)
	if next == "" {
		next = "/"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

type forbiddenUserError struct{ user, idToken string }

func (e *forbiddenUserError) Error() string { return "user " + e.user + " is not allowed" }

func (o *oidcAuth) completeLogin(r *http.Request) (s session, next string, err error) {
	c, err := r.Cookie(loginCookieName)
	if err != nil {
		return s, "", errors.New("login cookie missing or expired")
	}
	loginState, err := url.ParseQuery(c.Value)
	if err != nil {
		return s, "", err
	}
	q := r.URL.Query()
	if state := loginState.Get("state"); state == "" || q.Get("state") != state {
		return s, "", errors.New("state mismatch")
	}
	if e := q.Get("error"); e != "" {
		return s, "", errors.New("identity provider error: " + e + " " + q.Get("error_description"))
	}

	p, err := o.discover()
	if err != nil {
		return s, "", err
	}
	ctx := oidc.ClientContext(r.Context(), o.httpClient)
	tok, err := o.oauth2Config(p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(loginState.Get("verifier")))
	if err != nil {
		return s, "", err
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok {
		return s, "", errors.New("no id_token in token response")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: o.clientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return s, "", err
	}
	if idt.Nonce != loginState.Get("nonce") {
		return s, "", errors.New("nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return s, "", err
	}

	s = session{subject: idt.Subject, user: idt.Subject, idToken: rawIDToken}
	for _, name := range []string{"preferred_username", "email"} {
		if v, ok := claims[name].(string); ok && v != "" {
			s.user = v
			break
		}
	}
	s.admin = o.admins.matches(claims)
	if !s.admin && !o.users.matches(claims) {
		return session{}, "", &forbiddenUserError{user: s.user, idToken: rawIDToken}
	}
	return s, loginState.Get("next"), nil
}

func claimValues(claims map[string]any, path string) []string {
	var v any = claims
	for part := range strings.SplitSeq(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[part]
	}
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (o *oidcAuth) logout(w http.ResponseWriter, r *http.Request) {
	s, ok := o.session(r)
	if c, err := r.Cookie(sessionCookieName); err == nil {
		o.sessionsMu.Lock()
		delete(o.sessions, c.Value)
		o.sessionsMu.Unlock()
	}
	o.clearCookie(w, sessionCookieName, "/")

	redirect := "/"
	if ok {
		log.Printf("oidc logout: %s", sanitizeLog(s.user))
		if u := o.endSessionURL(s.idToken, ""); u != "" {
			redirect = u
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"redirect": redirect})
}

func (o *oidcAuth) endSessionURL(idToken, state string) string {
	if _, err := o.discover(); err != nil || o.endSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(o.endSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", o.clientID)
	q.Set("id_token_hint", idToken)
	q.Set("post_logout_redirect_uri", baseURL+"/")
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (o *oidcAuth) session(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return session{}, false
	}
	o.sessionsMu.Lock()
	defer o.sessionsMu.Unlock()
	s, ok := o.sessions[c.Value]
	if !ok || time.Now().After(s.expiresAt) {
		return session{}, false
	}
	return s, true
}

func (o *oidcAuth) sweepSessions() {
	o.sessionsMu.Lock()
	defer o.sessionsMu.Unlock()
	now := time.Now()
	for id, s := range o.sessions {
		if now.After(s.expiresAt) {
			delete(o.sessions, id)
		}
	}
}

func (o *oidcAuth) setCookie(w http.ResponseWriter, name, value, path string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   o.secure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (o *oidcAuth) clearCookie(w http.ResponseWriter, name, path string) {
	o.setCookie(w, name, "", path, -time.Second)
}
