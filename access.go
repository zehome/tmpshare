package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	visibilityPublic  = "public"
	visibilityUsers   = "users"
	visibilityPrivate = "private"

	channelReadOnly  = "ro"
	channelReadWrite = "rw"

	tokenCookieName     = "tmpshare_token"
	tokenSessionTTL     = 12 * time.Hour
	unlockCookieName    = "tmpshare_unlock"
	unlockCookieMaxAge  = 30 * 24 * time.Hour
	unlockMaxEntries    = 16
	unlockMaxFailuresIP = 10
	unlockWindow        = time.Minute
)

type identity struct {
	id     string
	name   string
	admin  bool
	method string
}

var (
	tokenSessionsMu sync.Mutex
	tokenSessions   = map[string]time.Time{}

	unlockSecret = func() []byte {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return b
	}()

	unlockFailuresMu sync.Mutex
	unlockFailures   = map[string][]time.Time{}
)

func resetAuthStateForTests() {
	tokenSessionsMu.Lock()
	tokenSessions = map[string]time.Time{}
	tokenSessionsMu.Unlock()

	unlockFailuresMu.Lock()
	unlockFailures = map[string][]time.Time{}
	unlockFailuresMu.Unlock()
}

func authenticate(r *http.Request) (identity, bool) {
	if oidcLogin != nil {
		if s, ok := oidcLogin.session(r); ok {
			return identity{id: s.subject, name: s.user, admin: s.admin, method: "oidc"}, true
		}
	}
	if uploadToken != "" {
		if c, err := r.Cookie(tokenCookieName); err == nil && validTokenSession(c.Value) {
			return identity{admin: true, method: "token"}, true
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

func validTokenSession(id string) bool {
	if id == "" {
		return false
	}
	tokenSessionsMu.Lock()
	defer tokenSessionsMu.Unlock()
	exp, ok := tokenSessions[id]
	if !ok || time.Now().After(exp) {
		delete(tokenSessions, id)
		return false
	}
	return true
}

func sweepTokenSessions() {
	now := time.Now()
	tokenSessionsMu.Lock()
	for id, exp := range tokenSessions {
		if now.After(exp) {
			delete(tokenSessions, id)
		}
	}
	tokenSessionsMu.Unlock()

	unlockFailuresMu.Lock()
	cutoff := now.Add(-unlockWindow)
	for ip, ts := range unlockFailures {
		kept := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(unlockFailures, ip)
		} else {
			unlockFailures[ip] = kept
		}
	}
	unlockFailuresMu.Unlock()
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

func authHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		authStatus(w, r)
	case http.MethodPost:
		tokenLogin(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func authStatusPayload(who identity) map[string]any {
	methods := []string{}
	if uploadToken != "" {
		methods = append(methods, "token")
	}
	if oidcLogin != nil {
		methods = append(methods, "oidc")
	}
	return map[string]any{
		"user":               who.name,
		"method":             who.method,
		"admin":              who.admin,
		"methods":            methods,
		"default_visibility": defaultVisibility,
		"default_expires":    formatCompactDuration(defaultExpires),
		"max_expires":        formatCompactDuration(maxExpires),
	}
}

func authStatus(w http.ResponseWriter, r *http.Request) {
	who, ok := authenticate(r)
	status := http.StatusOK
	if !ok {
		status = http.StatusUnauthorized
	}
	writeJSON(w, status, authStatusPayload(who))
}

func tokenLogin(w http.ResponseWriter, r *http.Request) {
	if uploadToken == "" {
		http.Error(w, "token login disabled", http.StatusForbidden)
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Token)), []byte(uploadToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := rand.Text()
	tokenSessionsMu.Lock()
	tokenSessions[id] = time.Now().Add(tokenSessionTTL)
	tokenSessionsMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     tokenCookieName,
		Value:    id,
		Path:     "/",
		MaxAge:   int(tokenSessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(baseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, authStatusPayload(identity{admin: true, method: "token"}))
}

func tokenLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(tokenCookieName); err == nil {
		tokenSessionsMu.Lock()
		delete(tokenSessions, c.Value)
		tokenSessionsMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     tokenCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(baseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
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

func validChannelMode(s string) bool {
	return s == channelReadOnly || s == channelReadWrite
}

func parseChannelMode(s string) (string, error) {
	if s == "" {
		return channelReadOnly, nil
	}
	if !validChannelMode(s) {
		return "", errors.New("must be ro or rw")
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

func (m meta) channelMode() string {
	if m.Channel == channelReadWrite {
		return channelReadWrite
	}
	return channelReadOnly
}

func (m meta) rev() int64 {
	if m.Rev <= 0 {
		return 1
	}
	return m.Rev
}

func (m meta) updatedAt() time.Time {
	if m.UpdatedAt.IsZero() {
		return m.CreatedAt
	}
	return m.UpdatedAt
}

func (m meta) leaseSeconds() int64 {
	if m.LeaseSeconds > 0 {
		return m.LeaseSeconds
	}
	secs := int64(m.ExpiresAt.Sub(m.CreatedAt).Seconds())
	if secs <= 0 {
		return int64(defaultExpires.Seconds())
	}
	return secs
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

func hashSharePassword(password string) (string, error) {
	if len(password) > 72 {
		return "", errors.New("password must be at most 72 bytes")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func verifySharePassword(hash, password string) bool {
	if hash == "" || password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func shareUnlockMAC(key, passwordHash string) string {
	mac := hmac.New(sha256.New, unlockSecret)
	mac.Write([]byte(key))
	mac.Write([]byte(":"))
	mac.Write([]byte(passwordHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func parseUnlockCookie(r *http.Request) map[string]string {
	out := map[string]string{}
	c, err := r.Cookie(unlockCookieName)
	if err != nil || c.Value == "" {
		return out
	}
	for entry := range strings.SplitSeq(c.Value, ",") {
		k, v, ok := strings.Cut(entry, ":")
		if ok && validKey(k) && v != "" {
			out[k] = v
		}
	}
	return out
}

func writeUnlockCookie(w http.ResponseWriter, r *http.Request, key, mac string) {
	existing := parseUnlockCookie(r)
	delete(existing, key)
	pairs := make([]string, 0, min(len(existing)+1, unlockMaxEntries))
	pairs = append(pairs, key+":"+mac)
	for k, v := range existing {
		if len(pairs) >= unlockMaxEntries {
			break
		}
		pairs = append(pairs, k+":"+v)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     unlockCookieName,
		Value:    strings.Join(pairs, ","),
		Path:     "/",
		MaxAge:   int(unlockCookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(baseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func clientIPKey(r *http.Request) string {
	addr := clientAddr(r)
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		return h
	}
	return addr
}

func allowUnlockAttempt(ip string) bool {
	now := time.Now()
	cutoff := now.Add(-unlockWindow)
	unlockFailuresMu.Lock()
	defer unlockFailuresMu.Unlock()
	kept := unlockFailures[ip][:0]
	for _, t := range unlockFailures[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	unlockFailures[ip] = kept
	return len(kept) < unlockMaxFailuresIP
}

func recordUnlockFailure(ip string) {
	unlockFailuresMu.Lock()
	unlockFailures[ip] = append(unlockFailures[ip], time.Now())
	unlockFailuresMu.Unlock()
}

func hasPasswordAccess(r *http.Request, who identity, authenticated bool, m meta) bool {
	if m.PasswordHash == "" {
		return true
	}
	if canManage(who, authenticated, m) {
		return true
	}
	if pw := r.Header.Get("X-Share-Password"); pw != "" {
		ip := clientIPKey(r)
		if !allowUnlockAttempt(ip) {
			return false
		}
		if verifySharePassword(m.PasswordHash, pw) {
			return true
		}
		recordUnlockFailure(ip)
		return false
	}
	got := parseUnlockCookie(r)[m.Key]
	if got == "" {
		return false
	}
	want := shareUnlockMAC(m.Key, m.PasswordHash)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func wantsHTML(r *http.Request) bool {
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*") && r.Header.Get("X-Share-Password") == "" && r.Method == http.MethodGet
}

func handleUnlock(w http.ResponseWriter, r *http.Request, key string) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	m, err := readMeta(key)
	if err != nil || time.Now().After(m.ExpiresAt) {
		http.NotFound(w, r)
		return
	}
	who, authenticated := authenticate(r)
	if !canRead(who, authenticated, m) {
		if !authenticated && oidcLogin != nil {
			http.Redirect(w, r, "/oidc/login?next="+url.QueryEscape("/"+m.Key), http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
		return
	}
	ip := clientIPKey(r)
	if !allowUnlockAttempt(ip) {
		http.Error(w, "too many password attempts", http.StatusTooManyRequests)
		return
	}

	var password, next string
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		var body struct {
			Password string `json:"password"`
			Next     string `json:"next"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
		password, next = body.Password, body.Next
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		_ = r.ParseForm()
		password = r.FormValue("password")
		next = r.FormValue("next")
	}
	if !localPath(next) || !strings.HasPrefix(next, "/"+m.Key) {
		next = "/" + m.Key
	}

	if m.PasswordHash != "" && !verifySharePassword(m.PasswordHash, password) {
		recordUnlockFailure(ip)
		if strings.HasPrefix(ct, "application/json") {
			http.Error(w, "invalid password", http.StatusUnauthorized)
			return
		}
		serveUnlockPage(w, m, next, "Mot de passe incorrect.")
		return
	}
	if m.PasswordHash != "" {
		writeUnlockCookie(w, r, m.Key, shareUnlockMAC(m.Key, m.PasswordHash))
	}
	if strings.HasPrefix(ct, "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{"unlocked": true, "next": next})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func serveUnlockPage(w http.ResponseWriter, m meta, next, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", indexCSP)
	status := http.StatusUnauthorized
	w.WriteHeader(status)

	errBlock := ""
	if errMsg != "" {
		errBlock = `<div class="err" role="alert">` + html.EscapeString(errMsg) + `</div>`
	}
	page := fmt.Sprintf(`<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Partage protégé · tmpshare</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg" />
<style>
@font-face{font-family:'Montserrat';font-style:normal;font-weight:100 900;font-display:swap;src:url('/static/fonts/montserrat.woff2') format('woff2');}
@font-face{font-family:'JetBrains Mono';font-style:normal;font-weight:100 800;font-display:swap;src:url('/static/fonts/jetbrains-mono.woff2') format('woff2');}
:root{--navy:#0A2A86;--azure:#0092F5;--bg:#F2F3F6;--surface:#FFFFFF;--panel:#F0F4FA;--border:rgba(10,42,134,.24);--text:#1E2436;--muted:#5B6478;--err:#B3261E;--err-bg:#FCEBEA;}
@media(prefers-color-scheme:dark){:root{--navy:#0A215E;--azure:#33BDF0;--bg:#0F1524;--surface:#151D30;--panel:#1A2338;--border:rgba(169,200,255,.26);--text:#EDF1F8;--muted:#9AA8C2;--err:#FF7A70;--err-bg:rgba(179,38,30,.24);}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;flex-direction:column;font-family:'Montserrat',system-ui,sans-serif;background:var(--bg);color:var(--text)}
header{background:#0A2A86;color:#fff;padding:0 22px;height:50px;display:flex;align-items:center;font-weight:700}
header .s{color:#33BDF0;font-family:'JetBrains Mono',monospace;margin:0 1px}
main{flex:1;display:flex;align-items:center;justify-content:center;padding:24px}
.card{width:100%%;max-width:420px;background:var(--surface);border:1px solid var(--border);border-radius:4px;padding:26px 28px}
h1{margin:0 0 6px;font-size:1.25rem}p{margin:0 0 18px;font-size:.85rem;color:var(--muted)}
.file{padding:10px 12px;background:var(--panel);border:1px solid var(--border);border-radius:4px;margin-bottom:18px;font-size:.82rem}
.file b{display:block;word-break:break-all}.file span{font-family:'JetBrains Mono',monospace;font-size:.72rem;color:var(--muted)}
.row{display:flex;gap:8px}input{flex:1;min-width:0;height:36px;padding:0 10px;border:1px solid var(--border);border-radius:4px;background:var(--surface);color:var(--text);font-family:'JetBrains Mono',monospace}
button{height:36px;padding:0 16px;border:none;border-radius:4px;background:#0092F5;color:#fff;font-family:inherit;font-weight:600;cursor:pointer}
.err{margin-top:10px;padding:8px 10px;border-radius:4px;background:var(--err-bg);color:var(--err);font-size:.8rem}
</style>
</head>
<body>
<header>tmp<span class="s">/</span>share</header>
<main>
  <form class="card" method="post" action="/%s/unlock">
    <h1>Partage protégé par mot de passe</h1>
    <p>Saisissez le mot de passe pour ouvrir ce partage.</p>
    <div class="file"><b>%s</b><span>%s · r%d</span></div>
    <input type="hidden" name="next" value="%s" />
    <div class="row">
      <input type="password" name="password" placeholder="Mot de passe" autofocus required />
      <button type="submit">Ouvrir</button>
    </div>
    %s
  </form>
</main>
</body>
</html>`,
		html.EscapeString(m.Key),
		html.EscapeString(m.Name),
		html.EscapeString(m.Key),
		m.rev(),
		html.EscapeString(next),
		errBlock,
	)
	_, _ = io.WriteString(w, page)
}
