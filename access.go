package main

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

const (
	visibilityPublic  = "public"
	visibilityUsers   = "users"
	visibilityPrivate = "private"
)

type identity struct {
	id     string
	name   string
	admin  bool
	method string
}

func authenticate(r *http.Request) (identity, bool) {
	if oidcLogin != nil {
		if s, ok := oidcLogin.session(r); ok {
			return identity{id: s.subject, name: s.user, admin: s.admin, method: "oidc"}, true
		}
	}
	got := r.Header.Get("X-Auth-Token")
	if got == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			got = strings.TrimPrefix(h, "Bearer ")
		}
	}
	if uploadToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(uploadToken)) == 1 {
		return identity{admin: true, method: "token"}, true
	}
	return identity{}, false
}

func authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := authenticate(r); !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

func authStatus(w http.ResponseWriter, r *http.Request) {
	methods := []string{}
	if uploadToken != "" {
		methods = append(methods, "token")
	}
	if oidcLogin != nil {
		methods = append(methods, "oidc")
	}
	who, ok := authenticate(r)
	status := http.StatusOK
	if !ok {
		status = http.StatusUnauthorized
	}
	writeJSON(w, status, map[string]any{
		"user":               who.name,
		"method":             who.method,
		"admin":              who.admin,
		"methods":            methods,
		"default_visibility": defaultVisibility,
	})
}

func validVisibility(s string) bool {
	return s == visibilityPublic || s == visibilityUsers || s == visibilityPrivate
}

func parseVisibility(s string) (string, error) {
	if s == "" {
		return defaultVisibility, nil
	}
	if !validVisibility(s) {
		return "", errors.New("must be public, users or private")
	}
	return s, nil
}

// Files stored without a visibility predate access control and stay public.
func (m meta) visibility() string {
	if m.Visibility == "" {
		return visibilityPublic
	}
	return m.Visibility
}

func ownsID(who identity, ownerID string) bool {
	return who.id != "" && who.id == ownerID
}

func canManageOwner(who identity, authenticated bool, ownerID string) bool {
	return authenticated && (who.admin || ownsID(who, ownerID))
}

func canManage(who identity, authenticated bool, m meta) bool {
	return canManageOwner(who, authenticated, m.OwnerID)
}

func canRead(who identity, authenticated bool, m meta) bool {
	switch m.visibility() {
	case visibilityPublic:
		return true
	case visibilityUsers:
		return authenticated
	default:
		return canManage(who, authenticated, m)
	}
}
