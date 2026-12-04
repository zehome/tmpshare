package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/tus/tusd/v2/pkg/filestore"
	tushandler "github.com/tus/tusd/v2/pkg/handler"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/text/unicode/norm"
)

var windowsDeviceFiles = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
	for i := range 10 {
		m[fmt.Sprintf("COM%d", i)] = true
		m[fmt.Sprintf("LPT%d", i)] = true
	}
	return m
}()

//go:embed web/index.html web/favicon.svg web/vendor web/static
var webFS embed.FS

var inlineContentTypes = map[string]bool{
	"application/javascript": true,
	"application/json":       true,
	"application/pdf":        true,
	"application/yaml":       true,
	"font/woff2":             true,
	"image/avif":             true,
	"image/gif":              true,
	"image/jpeg":             true,
	"image/png":              true,
	"image/svg+xml":          true,
	"image/webp":             true,
	"text/css":               true,
	"text/html":              true,
	"text/javascript":        true,
	"text/markdown":          true,
	"text/plain":             true,
	"text/yaml":              true,
}

const (
	indexCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	uploadReadTimeout = 60 * time.Second
	tusUploadMaxIdle  = 24 * time.Hour
	defaultMaxExpires = 30 * 24 * time.Hour
)

type meta struct {
	Key          string    `json:"key"`
	Name         string    `json:"name"`
	ContentType  string    `json:"content_type"`
	Size         int64     `json:"size"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at,omitempty"`
	LeaseSeconds int64     `json:"lease_seconds,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	OwnerID      string    `json:"owner_id,omitempty"`
	OwnerName    string    `json:"owner_name,omitempty"`
	Visibility   string    `json:"visibility,omitempty"`
	PasswordHash string    `json:"password_hash,omitempty"`
	Unpack       bool      `json:"unpack,omitempty"`
	EntryFile    string    `json:"entry_file,omitempty"`
	Channel      string    `json:"channel,omitempty"`
	Rev          int64     `json:"rev,omitempty"`
	DataRev      int64     `json:"data_rev,omitempty"`
}

type uploadResponse struct {
	Success           bool      `json:"success"`
	Key               string    `json:"key"`
	Name              string    `json:"name"`
	Size              int64     `json:"size"`
	Rev               int64     `json:"rev"`
	URL               string    `json:"url"`
	URLNamed          string    `json:"url_named"`
	ChannelURL        string    `json:"channel_url"`
	ExpiresAt         time.Time `json:"expires_at"`
	Visibility        string    `json:"visibility"`
	Channel           string    `json:"channel"`
	Unpack            bool      `json:"unpack"`
	PasswordProtected bool      `json:"password_protected"`
}

var (
	dataDir        string
	tusDir         string
	baseURL        string
	contentBaseURL string
	defaultExpires time.Duration
	maxExpires     time.Duration
	maxUploadSize  int64
	uploadToken    string

	tlsListen       string
	tlsDomains      []string
	tlsCacheDir     string
	tlsRedirectPort string
	tlsACMEEmail    string
	http3Enabled    bool
	behindProxy     bool

	oidcLogin         *oidcAuth
	defaultVisibility string

	buildVersion = "dev"

	assetVersion string
	renderedIdx  []byte

	mu sync.Mutex
)

func init() {
	h := sha256.New()
	for _, name := range []string{"web/index.html", "web/vendor/app.js", "web/favicon.svg"} {
		b, _ := webFS.ReadFile(name)
		h.Write(b)
	}
	assetVersion = hex.EncodeToString(h.Sum(nil))[:12]

	raw, err := webFS.ReadFile("web/index.html")
	if err == nil {
		for _, target := range []string{
			"/vendor/app.js",
			"/favicon.svg",
			"/static/fonts/montserrat.woff2",
			"/static/fonts/montserrat-italic.woff2",
			"/static/fonts/jetbrains-mono.woff2",
		} {
			raw = bytes.ReplaceAll(raw, []byte(target), []byte(target+"?v="+assetVersion))
		}
		renderedIdx = raw
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func contentBase() string {
	if contentBaseURL != "" {
		return contentBaseURL
	}
	return baseURL
}

func shareURLs(m meta) (shortURL, namedURL, chanURL string) {
	cb := contentBase()
	chanURL = fmt.Sprintf("%s/ch/%s", baseURL, m.Key)
	if m.Unpack {
		shortURL = fmt.Sprintf("%s/%s/", cb, m.Key)
		if m.EntryFile != "" && !strings.EqualFold(m.EntryFile, "index.html") {
			namedURL = fmt.Sprintf("%s/%s/%s", cb, m.Key, m.EntryFile)
		} else {
			namedURL = shortURL
		}
		return shortURL, namedURL, chanURL
	}
	shortURL = fmt.Sprintf("%s/%s", cb, m.Key)
	namedURL = fmt.Sprintf("%s/%s/%s", cb, m.Key, urlEncode(m.Name))
	return shortURL, namedURL, chanURL
}

func main() {
	dataDir = envOr("DATA_DIR", "./data")
	tusDir = filepath.Join(dataDir, "tus")
	baseURL = strings.TrimRight(envOr("BASE_URL", "http://localhost:8080"), "/")
	contentBaseURL = strings.TrimRight(os.Getenv("CONTENT_BASE_URL"), "/")
	listen := envOr("LISTEN", ":8080")
	uploadToken = os.Getenv("UPLOAD_TOKEN")

	d, err := parseDuration(envOr("DEFAULT_EXPIRES", "168h"))
	if err != nil || d <= 0 {
		log.Fatalf("invalid DEFAULT_EXPIRES: %v", err)
	}
	defaultExpires = d
	maxExpires = max(defaultExpires, defaultMaxExpires)
	if v := os.Getenv("MAX_EXPIRES"); v != "" {
		maxExpires, err = parseDuration(v)
		if err != nil || maxExpires <= 0 {
			log.Fatalf("invalid MAX_EXPIRES: %q", v)
		}
	}

	if issuer := os.Getenv("OIDC_ISSUER_URL"); issuer != "" {
		if oidcLogin, err = newOIDCAuth(issuer); err != nil {
			log.Fatalf("oidc: %v", err)
		}
	}
	if uploadToken == "" && oidcLogin == nil {
		log.Fatal("UPLOAD_TOKEN or OIDC_ISSUER_URL is required")
	}
	defaultVisibility = visibilityPublic
	if oidcLogin != nil {
		defaultVisibility = visibilityUsers
	}
	if v := os.Getenv("DEFAULT_VISIBILITY"); v != "" {
		if !validVisibility(v) {
			log.Fatalf("invalid DEFAULT_VISIBILITY: %q", v)
		}
		defaultVisibility = v
	}

	if v := os.Getenv("MAX_UPLOAD_SIZE"); v != "" {
		maxUploadSize, err = strconv.ParseInt(v, 10, 64)
		if err != nil || maxUploadSize < 0 {
			log.Fatalf("invalid MAX_UPLOAD_SIZE: %q", v)
		}
	}

	tlsListen = os.Getenv("TLS_LISTEN")
	if d := os.Getenv("TLS_DOMAINS"); d != "" {
		for s := range strings.SplitSeq(d, ",") {
			if s = strings.TrimSpace(s); s != "" {
				tlsDomains = append(tlsDomains, s)
			}
		}
	}
	tlsCacheDir = envOr("TLS_CACHE_DIR", filepath.Join(dataDir, "autocert"))
	tlsACMEEmail = os.Getenv("TLS_ACME_EMAIL")
	tlsRedirectPort = os.Getenv("TLS_REDIRECT_PORT")
	if tlsRedirectPort == "" && tlsListen != "" {
		if _, p, err := net.SplitHostPort(tlsListen); err == nil {
			tlsRedirectPort = p
		}
	}
	switch strings.ToLower(os.Getenv("HTTP3")) {
	case "1", "true", "yes", "on":
		http3Enabled = true
	}
	behindProxy = tlsListen == ""

	if err := os.MkdirAll(tusDir, 0o755); err != nil {
		log.Fatalf("create %s: %v", tusDir, err)
	}

	mux, err := newMux()
	if err != nil {
		log.Fatal(err)
	}
	if oidcLogin != nil {
		go func() {
			if _, err := oidcLogin.discover(); err != nil {
				log.Printf("oidc discovery: %v", err)
			}
		}()
	}

	go janitor()

	if tlsListen != "" {
		if len(tlsDomains) == 0 {
			log.Fatal("TLS_LISTEN is set but TLS_DOMAINS is missing (autocert needs the list of allowed domains)")
		}
		if err := os.MkdirAll(tlsCacheDir, 0o700); err != nil {
			log.Fatalf("create %s: %v", tlsCacheDir, err)
		}
		serveTLS(securityHeaders(mux), listen)
		return
	}

	srv := &http.Server{
		Addr:              listen,
		Handler:           accessLogger(securityHeaders(mux), "http"),
		ReadHeaderTimeout: 30 * time.Second,
	}
	log.Printf("tmpshare listening on %s, data=%s base=%s default-expires=%s",
		listen, dataDir, baseURL, defaultExpires)
	log.Fatal(srv.ListenAndServe())
}

func newMux() (*http.ServeMux, error) {
	tusH, err := setupTus()
	if err != nil {
		return nil, fmt.Errorf("tusd setup: %w", err)
	}
	assets, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, fmt.Errorf("embedded web assets: %w", err)
	}
	assetHandler := serveAssets(http.FileServerFS(assets))

	mux := http.NewServeMux()
	mux.HandleFunc("/", root)
	mux.HandleFunc("/favicon.svg", serveFavicon)
	mux.Handle("/vendor/", assetHandler)
	mux.Handle("/static/", assetHandler)
	mux.HandleFunc("/u/", authed(upload))
	mux.HandleFunc("/list", authed(list))
	mux.HandleFunc("/events", authed(dashboardEvents))
	mux.HandleFunc("/finalize/", authed(finalize))
	mux.HandleFunc("/api/", authed(apiFile))
	mux.HandleFunc("/ch/", channelHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"version": buildVersion})
	})
	mux.HandleFunc("/auth", authHandler)
	mux.HandleFunc("POST /auth/logout", tokenLogout)
	if oidcLogin != nil {
		mux.HandleFunc("GET /oidc/login", oidcLogin.login)
		mux.HandleFunc("GET /oidc/callback", oidcLogin.callback)
		mux.HandleFunc("POST /oidc/logout", oidcLogin.logout)
	}
	mux.Handle("/files/", http.StripPrefix("/files", authedTus(tusH)))
	return mux, nil
}

func serveTLS(mux http.Handler, listen string) {
	m := &autocert.Manager{
		Cache:      autocert.DirCache(tlsCacheDir),
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(tlsDomains...),
		Email:      tlsACMEEmail,
	}
	if dir := os.Getenv("TLS_ACME_DIRECTORY_URL"); dir != "" {
		m.Client = &acme.Client{DirectoryURL: dir}
		log.Printf("autocert: using ACME directory %s", dir)
	}

	tlsCfg := m.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12

	var tlsHandler http.Handler = mux
	if http3Enabled && tlsRedirectPort != "" {
		tlsHandler = withAltSvc(mux, tlsRedirectPort)
	}

	tlsSrv := &http.Server{
		Addr:              tlsListen,
		Handler:           accessLogger(tlsHandler, "https"),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 30 * time.Second,
	}

	plainSrv := &http.Server{
		Addr:              listen,
		Handler:           accessLogger(m.HTTPHandler(redirectToTLSHandler(tlsRedirectPort)), "http"),
		ReadHeaderTimeout: 30 * time.Second,
	}

	plainLn, err := net.Listen("tcp", plainSrv.Addr)
	if err != nil {
		log.Fatalf("plain http listen %s: %v", plainSrv.Addr, err)
	}
	go func() {
		log.Printf("tmpshare HTTP to HTTPS redirect (and ACME HTTP-01) on %s", listen)
		if err := plainSrv.Serve(plainLn); err != nil {
			log.Fatalf("plain http: %v", err)
		}
	}()

	go warmAutocert(m, tlsDomains)

	if http3Enabled {
		h3 := &http3.Server{
			Addr:      tlsListen,
			Handler:   accessLogger(tlsHandler, "h3"),
			TLSConfig: http3.ConfigureTLSConfig(tlsCfg),
		}
		go func() {
			log.Printf("tmpshare HTTP/3 (QUIC) on %s/udp", tlsListen)
			if err := h3.ListenAndServe(); err != nil {
				log.Printf("http3: %v", err)
			}
		}()
	}

	log.Printf("tmpshare HTTPS on %s, domains=%v http3=%v", tlsListen, tlsDomains, http3Enabled)
	log.Fatal(tlsSrv.ListenAndServeTLS("", ""))
}

func redirectToTLSHandler(port string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
			host = h
		}
		target := "https://" + host
		if port != "" && port != "443" {
			target += ":" + port
		}
		target += r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

func warmAutocert(m *autocert.Manager, domains []string) {
	for _, d := range domains {
		hello := &tls.ClientHelloInfo{
			ServerName:      d,
			SupportedProtos: []string{"h2", "http/1.1"},
		}
		if _, err := m.GetCertificate(hello); err != nil {
			log.Printf("autocert warm %s: %v", d, err)
			continue
		}
		log.Printf("autocert: certificate ready for %s", d)
	}
}

func withAltSvc(h http.Handler, port string) http.Handler {
	altSvc := fmt.Sprintf(`h3=":%s"; ma=2592000`, port)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", altSvc)
		h.ServeHTTP(w, r)
	})
}

func accessLogger(h http.Handler, proto string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		lw := &logResponseWriter{ResponseWriter: w}
		h.ServeHTTP(lw, r)
		status := lw.status
		if status == 0 {
			status = http.StatusOK
		}
		log.Printf("%s %s %s %s %d %d %s",
			sanitizeLog(clientAddr(r)), proto, sanitizeLog(r.Method), sanitizeLog(r.URL.RequestURI()),
			status, lw.bytes, time.Since(start).Round(time.Microsecond))
	})
}

func clientAddr(r *http.Request) string {
	if behindProxy {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			last := fwd
			if i := strings.LastIndexByte(fwd, ','); i >= 0 {
				last = fwd[i+1:]
			}
			last = strings.TrimSpace(last)
			if net.ParseIP(last) != nil {
				return last
			}
		}
	}
	return r.RemoteAddr
}

func sanitizeLog(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

type logResponseWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *logResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *logResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *logResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *logResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func root(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		serveIndex(w, r)
	case p == "/" && r.Method == http.MethodPost:
		authed(uploadMultipart)(w, r)
	default:
		rest := strings.TrimPrefix(p, "/")
		key, tail, _ := strings.Cut(rest, "/")
		if !validKey(key) {
			http.NotFound(w, r)
			return
		}
		if tail == "unlock" && r.Method == http.MethodPost {
			handleUnlock(w, r, key)
			return
		}
		download(w, r, key)
	}
}

func serveIndex(w http.ResponseWriter, _ *http.Request) {
	if len(renderedIdx) == 0 {
		internalError(w, errors.New("missing embedded index.html"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Security-Policy", indexCSP)
	_, _ = w.Write(renderedIdx)
}

func serveAssets(fileServer http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("v") == assetVersion {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		fileServer.ServeHTTP(w, r)
	})
}

func securityHeaders(h http.Handler) http.Handler {
	h = http.NewCrossOriginProtection().Handler(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func internalError(w http.ResponseWriter, err error) {
	log.Printf("internal error: %v", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func uploadError(w http.ResponseWriter, err error) {
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}
	internalError(w, err)
}

func serveFavicon(w http.ResponseWriter, r *http.Request) {
	b, err := webFS.ReadFile("web/favicon.svg")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	if r != nil && r.URL.Query().Get("v") == assetVersion {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	_, _ = w.Write(b)
}

type idleTimeoutReader struct {
	r       io.Reader
	rc      *http.ResponseController
	timeout time.Duration
}

func (r *idleTimeoutReader) Read(p []byte) (int, error) {
	if r.timeout > 0 {
		_ = r.rc.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return r.r.Read(p)
}

func newBodyReader(w http.ResponseWriter, body io.ReadCloser) io.ReadCloser {
	rc := http.NewResponseController(w)
	timed := struct {
		io.Reader
		io.Closer
	}{
		Reader: &idleTimeoutReader{r: body, rc: rc, timeout: uploadReadTimeout},
		Closer: body,
	}
	if maxUploadSize > 0 {
		return http.MaxBytesReader(w, timed, maxUploadSize)
	}
	return timed
}

type uploadOptions struct {
	replaceKey  string
	rawExpires  string
	rawVis      string
	rawChannel  string
	rawUnpack   string
	rawPassword string
}

func parseReplaceTarget(who identity, authenticated bool, key string) (meta, error) {
	if !validKey(key) {
		return meta{}, errors.New("invalid replace key")
	}
	existing, err := readMeta(key)
	if err != nil || time.Now().After(existing.ExpiresAt) {
		return meta{}, os.ErrNotExist
	}
	if !canManage(who, authenticated, existing) {
		return meta{}, os.ErrNotExist
	}
	return existing, nil
}

func upload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	who, authenticated := authenticate(r)
	tail := strings.TrimPrefix(r.URL.Path, "/u/")
	q := r.URL.Query()

	opts := uploadOptions{
		replaceKey:  q.Get("replace"),
		rawExpires:  q.Get("expires"),
		rawVis:      q.Get("visibility"),
		rawChannel:  q.Get("channel"),
		rawUnpack:   q.Get("unpack"),
		rawPassword: q.Get("password"),
	}
	if opts.rawPassword == "" {
		opts.rawPassword = r.Header.Get("X-Share-Password")
	}

	rawName := tail
	if first, rest, hasSlash := strings.Cut(tail, "/"); hasSlash && rest != "" {
		opts.replaceKey = first
		rawName = rest
	}
	name := sanitizeName(rawName)
	if name == "" {
		http.Error(w, "missing file name, use PUT /u/{name}", http.StatusBadRequest)
		return
	}
	if opts.replaceKey != "" {
		if _, err := parseReplaceTarget(who, authenticated, opts.replaceKey); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.NotFound(w, r)
				return
			}
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}

	validated, err := validateUploadOptions(opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	body := newBodyReader(w, r.Body)
	defer body.Close()

	tmpPath, size, err := writeTempUpload(body)
	if err != nil {
		uploadError(w, err)
		return
	}
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	ct := detectContentType(name, r.Header.Get("Content-Type"))
	resp, status, err := finalizeUploadedFile(tmpPath, size, who, authenticated, name, ct, validated)
	if err != nil {
		if status >= 400 && status < 500 {
			http.Error(w, err.Error(), status)
			return
		}
		uploadError(w, err)
		return
	}
	tmpPath = ""
	writeJSON(w, http.StatusOK, resp)
}

func uploadMultipart(w http.ResponseWriter, r *http.Request) {
	who, authenticated := authenticate(r)
	r.Body = newBodyReader(w, r.Body)
	defer r.Body.Close()

	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "invalid multipart body", http.StatusBadRequest)
		return
	}

	var (
		tmpPath      string
		size         int64
		sawFile      bool
		partFileName string
		ct           string
		formName     string
		opts         uploadOptions
	)
	opts.rawPassword = r.Header.Get("X-Share-Password")

	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				uploadError(w, err)
				return
			}
			http.Error(w, "invalid multipart body", http.StatusBadRequest)
			return
		}
		switch part.FormName() {
		case "file":
			if sawFile {
				_, rerr := io.Copy(io.Discard, part)
				_ = part.Close()
				if rerr != nil {
					if _, tooLarge := errors.AsType[*http.MaxBytesError](rerr); tooLarge {
						uploadError(w, rerr)
						return
					}
					http.Error(w, "invalid multipart body", http.StatusBadRequest)
					return
				}
				continue
			}
			sawFile = true
			partFileName = part.FileName()
			ct = part.Header.Get("Content-Type")
			tmpPath, size, err = writeTempUpload(part)
			_ = part.Close()
			if err != nil {
				uploadError(w, err)
				return
			}
		case "name", "expires", "visibility", "password", "unpack", "channel", "replace":
			b, rerr := io.ReadAll(io.LimitReader(part, 1024))
			_ = part.Close()
			if rerr != nil {
				if _, tooLarge := errors.AsType[*http.MaxBytesError](rerr); tooLarge {
					uploadError(w, rerr)
					return
				}
				http.Error(w, "invalid multipart body", http.StatusBadRequest)
				return
			}
			val := string(b)
			switch part.FormName() {
			case "name":
				formName = val
			case "expires":
				opts.rawExpires = val
			case "visibility":
				opts.rawVis = val
			case "password":
				opts.rawPassword = val
			case "unpack":
				opts.rawUnpack = val
			case "channel":
				opts.rawChannel = val
			case "replace":
				opts.replaceKey = val
			}
		default:
			_, rerr := io.Copy(io.Discard, part)
			_ = part.Close()
			if rerr != nil {
				if _, tooLarge := errors.AsType[*http.MaxBytesError](rerr); tooLarge {
					uploadError(w, rerr)
					return
				}
				http.Error(w, "invalid multipart body", http.StatusBadRequest)
				return
			}
		}
	}

	if !sawFile {
		http.Error(w, "missing 'file' field", http.StatusBadRequest)
		return
	}
	name := formName
	if name == "" {
		name = partFileName
	}
	name = sanitizeName(name)
	if name == "" {
		http.Error(w, "empty file name", http.StatusBadRequest)
		return
	}

	validated, err := validateUploadOptions(opts)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, status, err := finalizeUploadedFile(tmpPath, size, who, authenticated, name, detectContentType(name, ct), validated)
	if err != nil {
		if status >= 400 && status < 500 {
			http.Error(w, err.Error(), status)
			return
		}
		uploadError(w, err)
		return
	}
	tmpPath = ""
	writeJSON(w, http.StatusOK, resp)
}

type validatedUpload struct {
	replaceKey   string
	hasExpires   bool
	expires      time.Duration
	hasVis       bool
	visibility   string
	hasChannel   bool
	channel      string
	hasUnpack    bool
	unpack       bool
	passwordHash string
}

func validateUploadOptions(opts uploadOptions) (validatedUpload, error) {
	var out validatedUpload
	out.replaceKey = strings.TrimSpace(opts.replaceKey)
	if opts.rawExpires != "" {
		d, err := parseExpires(opts.rawExpires)
		if err != nil {
			return out, fmt.Errorf("invalid expires: %w", err)
		}
		out.hasExpires, out.expires = true, d
	} else {
		out.expires = defaultExpires
	}
	if opts.rawVis != "" {
		v, err := parseVisibility(opts.rawVis)
		if err != nil {
			return out, fmt.Errorf("invalid visibility: %w", err)
		}
		out.hasVis, out.visibility = true, v
	} else {
		out.visibility = defaultVisibility
	}
	if opts.rawChannel != "" {
		ch, err := parseChannelMode(opts.rawChannel)
		if err != nil {
			return out, fmt.Errorf("invalid channel: %w", err)
		}
		out.hasChannel, out.channel = true, ch
	} else {
		out.channel = channelReadOnly
	}
	if opts.rawUnpack != "" {
		out.hasUnpack = true
		out.unpack = parseBoolFlag(opts.rawUnpack)
	}
	if opts.rawPassword != "" {
		h, err := hashSharePassword(opts.rawPassword)
		if err != nil {
			return out, err
		}
		out.passwordHash = h
	}
	return out, nil
}

func finalizeUploadedFile(tmpPath string, size int64, who identity, authenticated bool, name, contentType string, v validatedUpload) (*uploadResponse, int, error) {
	var existing meta
	isReplace := v.replaceKey != ""
	if isReplace {
		var err error
		existing, err = parseReplaceTarget(who, authenticated, v.replaceKey)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, http.StatusNotFound, errors.New("share not found")
			}
			return nil, http.StatusBadRequest, err
		}
	}

	wantUnpack := v.unpack
	if !v.hasUnpack && strings.HasSuffix(strings.ToLower(name), ".zip") && (isReplace && existing.Unpack || isMd2htmlZip(tmpPath)) {
		wantUnpack = true
	}

	var unpackedTmp string
	var entryFile string
	if wantUnpack {
		var err error
		unpackedTmp, entryFile, err = extractZipToTempDir(tmpPath)
		if err != nil {
			return nil, http.StatusBadRequest, err
		}
		defer func() {
			if unpackedTmp != "" {
				_ = os.RemoveAll(unpackedTmp)
			}
		}()
	}

	mu.Lock()
	var m meta
	now := time.Now().UTC()

	if isReplace {
		cur, err := readMetaUnlocked(v.replaceKey)
		if err != nil || now.After(cur.ExpiresAt) || !canManage(who, authenticated, cur) {
			mu.Unlock()
			return nil, http.StatusNotFound, errors.New("share not found")
		}
		m = cur
		m.Name = name
		m.ContentType = contentType
		m.Size = size
		m.UpdatedAt = now
		m.Rev = cur.rev() + 1
		m.Unpack = wantUnpack
		m.EntryFile = entryFile
		if v.hasExpires {
			m.ExpiresAt = now.Add(v.expires)
			m.LeaseSeconds = int64(v.expires.Seconds())
		}
		if v.hasVis {
			m.Visibility = v.visibility
		}
		if v.hasChannel {
			m.Channel = v.channel
		}
		if v.passwordHash != "" {
			m.PasswordHash = v.passwordHash
		}
	} else {
		key, err := newKey()
		if err != nil {
			mu.Unlock()
			return nil, http.StatusInternalServerError, err
		}
		m = meta{
			Key:          key,
			Name:         name,
			ContentType:  contentType,
			Size:         size,
			CreatedAt:    now,
			UpdatedAt:    now,
			LeaseSeconds: int64(v.expires.Seconds()),
			ExpiresAt:    now.Add(v.expires),
			OwnerID:      who.id,
			OwnerName:    who.name,
			Visibility:   v.visibility,
			PasswordHash: v.passwordHash,
			Unpack:       wantUnpack,
			EntryFile:    entryFile,
			Channel:      v.channel,
			Rev:          1,
		}
	}

	dataPath := filepath.Join(dataDir, m.Key)
	if err := os.Rename(tmpPath, dataPath); err != nil {
		mu.Unlock()
		return nil, http.StatusInternalServerError, err
	}
	if wantUnpack || (isReplace && existing.Unpack) {
		if err := swapUnpackedDir(m.Key, unpackedTmp); err != nil {
			mu.Unlock()
			return nil, http.StatusInternalServerError, err
		}
		unpackedTmp = ""
	}
	if err := writeMeta(m.Key, m); err != nil {
		if !isReplace {
			_ = os.Remove(dataPath)
			_ = os.RemoveAll(filepath.Join(dataDir, m.Key+".dir"))
		}
		mu.Unlock()
		return nil, http.StatusInternalServerError, err
	}
	mu.Unlock()

	eventName := "created"
	if isReplace {
		eventName = "revision"
	}
	hub.publish(m.Key, eventName, map[string]any{
		"key":        m.Key,
		"name":       m.Name,
		"rev":        m.rev(),
		"updated_at": m.updatedAt(),
	})

	shortURL, namedURL, chanURL := shareURLs(m)
	return &uploadResponse{
		Success:           true,
		Key:               m.Key,
		Name:              m.Name,
		Size:              m.Size,
		Rev:               m.rev(),
		URL:               shortURL,
		URLNamed:          namedURL,
		ChannelURL:        chanURL,
		ExpiresAt:         m.ExpiresAt,
		Visibility:        m.visibility(),
		Channel:           m.channelMode(),
		Unpack:            m.Unpack,
		PasswordProtected: m.PasswordHash != "",
	}, http.StatusOK, nil
}

func setupTus() (http.Handler, error) {
	store := filestore.New(tusDir)
	composer := tushandler.NewStoreComposer()
	store.UseIn(composer)

	cfg := tushandler.Config{
		BasePath:                "/files/",
		StoreComposer:           composer,
		MaxSize:                 maxUploadSize,
		DisableDownload:         true,
		DisableConcatenation:    true,
		Cors:                    &tushandler.CorsConfig{Disable: true},
		RespectForwardedHeaders: behindProxy,
		PreUploadCreateCallback: prepareTusUpload,
		PreFinishResponseCallback: func(evt tushandler.HookEvent) (tushandler.HTTPResponse, error) {
			return finalizeTus(evt.Upload)
		},
	}
	return tushandler.NewHandler(cfg)
}

func prepareTusUpload(evt tushandler.HookEvent) (tushandler.HTTPResponse, tushandler.FileInfoChanges, error) {
	req := &http.Request{Header: evt.HTTPRequest.Header}
	who, ok := authenticate(req)

	rawVis := evt.Upload.MetaData["visibility"]
	if rawVis != "" {
		if _, err := parseVisibility(rawVis); err != nil {
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_VISIBILITY", "invalid visibility: "+err.Error(), http.StatusBadRequest)
		}
	}
	if rawExpires := evt.Upload.MetaData["expires"]; rawExpires != "" {
		if _, err := parseExpires(rawExpires); err != nil {
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_EXPIRES", "invalid expires: "+err.Error(), http.StatusBadRequest)
		}
	}
	if rawChannel := evt.Upload.MetaData["channel"]; rawChannel != "" {
		if _, err := parseChannelMode(rawChannel); err != nil {
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_CHANNEL", "invalid channel: "+err.Error(), http.StatusBadRequest)
		}
	}
	replaceKey := strings.TrimSpace(evt.Upload.MetaData["replace"])
	if replaceKey != "" {
		if _, err := parseReplaceTarget(who, ok, replaceKey); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
					tushandler.NewError("ERR_NOT_FOUND", "share not found", http.StatusNotFound)
			}
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_REPLACE", err.Error(), http.StatusBadRequest)
		}
	}

	metaData := tushandler.MetaData{
		"owner_id":   who.id,
		"owner_name": who.name,
		"owner_adm":  strconv.FormatBool(who.admin),
	}
	if rawPwd := evt.Upload.MetaData["password"]; rawPwd != "" {
		h, err := hashSharePassword(rawPwd)
		if err != nil {
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_PASSWORD", err.Error(), http.StatusBadRequest)
		}
		metaData["password_hash"] = h
	}
	for _, k := range []string{"filename", "filetype", "expires", "visibility", "channel", "unpack", "replace"} {
		if v, exists := evt.Upload.MetaData[k]; exists && v != "" {
			metaData[k] = v
		}
	}
	if _, exists := metaData["visibility"]; !exists && replaceKey == "" {
		metaData["visibility"] = defaultVisibility
	}
	return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{MetaData: metaData}, nil
}

func validTusID(id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\.") && filepath.IsLocal(id+".info")
}

func readTusInfo(id string) (tushandler.FileInfo, error) {
	var info tushandler.FileInfo
	b, err := os.ReadFile(filepath.Join(tusDir, id+".info"))
	if err != nil {
		return info, err
	}
	err = json.Unmarshal(b, &info)
	return info, err
}

func authedTus(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, ok := authenticate(r)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if id := strings.Trim(r.URL.Path, "/"); id != "" {
			if !validTusID(id) {
				http.NotFound(w, r)
				return
			}
			info, err := readTusInfo(id)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					http.NotFound(w, r)
					return
				}
				internalError(w, err)
				return
			}
			if !canManageOwner(who, ok, info.MetaData["owner_id"]) {
				http.NotFound(w, r)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

type finalizedUpload struct {
	Key               string    `json:"key"`
	Name              string    `json:"name"`
	Rev               int64     `json:"rev"`
	URL               string    `json:"url"`
	URLNamed          string    `json:"url_named"`
	ChannelURL        string    `json:"channel_url"`
	ExpiresAt         time.Time `json:"expires_at"`
	Size              int64     `json:"size"`
	Visibility        string    `json:"visibility"`
	Channel           string    `json:"channel"`
	Unpack            bool      `json:"unpack"`
	PasswordProtected bool      `json:"password_protected"`
	OwnerID           string    `json:"owner_id,omitempty"`
}

func finalizeTus(info tushandler.FileInfo) (tushandler.HTTPResponse, error) {
	name := sanitizeName(info.MetaData["filename"])
	if name == "" {
		name = "upload.bin"
	}
	ct := detectContentType(name, info.MetaData["filetype"])

	v := validatedUpload{
		replaceKey:   info.MetaData["replace"],
		expires:      defaultExpires,
		visibility:   defaultVisibility,
		channel:      channelReadOnly,
		passwordHash: info.MetaData["password_hash"],
	}
	if rawExp := info.MetaData["expires"]; rawExp != "" {
		if d, err := parseExpires(rawExp); err == nil {
			v.hasExpires, v.expires = true, d
		}
	}
	if rawVis := info.MetaData["visibility"]; rawVis != "" {
		if vis, err := parseVisibility(rawVis); err == nil {
			v.hasVis, v.visibility = true, vis
		}
	}
	if rawCh := info.MetaData["channel"]; rawCh != "" {
		if ch, err := parseChannelMode(rawCh); err == nil {
			v.hasChannel, v.channel = true, ch
		}
	}
	if rawUnp := info.MetaData["unpack"]; rawUnp != "" {
		v.hasUnpack, v.unpack = true, parseBoolFlag(rawUnp)
	}

	who := identity{
		id:    info.MetaData["owner_id"],
		name:  info.MetaData["owner_name"],
		admin: info.MetaData["owner_adm"] == "true",
	}
	src := filepath.Join(tusDir, info.ID)
	resp, status, err := finalizeUploadedFile(src, info.Size, who, true, name, ct, v)
	if err != nil {
		_ = os.Remove(src)
		_ = os.Remove(filepath.Join(tusDir, info.ID+".info"))
		if status >= 400 && status < 500 {
			return tushandler.HTTPResponse{}, tushandler.NewError("ERR_FINALIZE", err.Error(), status)
		}
		return tushandler.HTTPResponse{}, err
	}
	_ = os.Remove(filepath.Join(tusDir, info.ID+".info"))

	mapPath := filepath.Join(tusDir, "done_"+info.ID+".json")
	mapData, _ := json.Marshal(finalizedUpload{
		Key:               resp.Key,
		Name:              resp.Name,
		Rev:               resp.Rev,
		URL:               resp.URL,
		URLNamed:          resp.URLNamed,
		ChannelURL:        resp.ChannelURL,
		ExpiresAt:         resp.ExpiresAt,
		Size:              resp.Size,
		Visibility:        resp.Visibility,
		Channel:           resp.Channel,
		Unpack:            resp.Unpack,
		PasswordProtected: resp.PasswordProtected,
		OwnerID:           who.id,
	})
	if err := os.WriteFile(mapPath, mapData, 0o600); err != nil {
		log.Printf("finalize: write mapping: %v", err)
	}

	return tushandler.HTTPResponse{
		Header: tushandler.HTTPHeader{
			"X-Tmpshare-Key": resp.Key,
			"X-Tmpshare-URL": resp.URL,
			"X-Tmpshare-Rev": strconv.FormatInt(resp.Rev, 10),
		},
	}, nil
}

func finalize(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/finalize/")
	if !validTusID(id) {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	who, ok := authenticate(r)
	mapPath := filepath.Join(tusDir, "done_"+id+".json")

	mu.Lock()
	b, err := os.ReadFile(mapPath)
	if err != nil {
		mu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			http.Error(w, "not ready yet", http.StatusNotFound)
			return
		}
		internalError(w, err)
		return
	}
	var done finalizedUpload
	if err := json.Unmarshal(b, &done); err != nil {
		mu.Unlock()
		internalError(w, err)
		return
	}
	if !canManageOwner(who, ok, done.OwnerID) {
		mu.Unlock()
		http.NotFound(w, r)
		return
	}
	_ = os.Remove(mapPath)
	mu.Unlock()

	done.OwnerID = ""
	writeJSON(w, http.StatusOK, done)
}

func writeTempUpload(body io.Reader) (string, int64, error) {
	tmp, err := os.CreateTemp(tusDir, "upload-*")
	if err != nil {
		return "", 0, err
	}
	tmpPath := tmp.Name()
	n, err := io.Copy(tmp, body)
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, err
	}
	return tmpPath, n, nil
}

func download(w http.ResponseWriter, r *http.Request, key string) {
	m, err := readMeta(key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		internalError(w, err)
		return
	}
	if time.Now().After(m.ExpiresAt) {
		_ = purge(key)
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	who, authenticated := authenticate(r)
	if !canRead(who, authenticated, m) {
		if !authenticated && oidcLogin != nil {
			http.Redirect(w, r, "/oidc/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
		return
	}
	if !hasPasswordAccess(r, who, authenticated, m) {
		if r.Method == http.MethodGet && r.Header.Get("X-Share-Password") == "" {
			serveUnlockPage(w, m, r.URL.RequestURI(), "")
			return
		}
		http.Error(w, "password required", http.StatusUnauthorized)
		return
	}

	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	forceDownload := parseBoolFlag(r.URL.Query().Get("download"))
	if m.Unpack && !forceDownload {
		serveUnpacked(w, r, m)
		return
	}

	expected := "/" + m.Key
	if (r.URL.Path == expected || r.URL.Path == expected+"/") && !forceDownload {
		target := expected + "/" + urlEncode(m.Name)
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	dataPath := filepath.Join(dataDir, m.Key)
	f, err := os.Open(dataPath)
	if err != nil {
		internalError(w, err)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		internalError(w, err)
		return
	}

	ct := detectContentType(m.Name, m.ContentType)
	disp := dispositionFor(ct)
	if forceDownload {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", contentDisposition(disp, m.Name))
	setShareHeaders(w, r, m, ct)
	http.ServeContent(w, r, m.Name, st.ModTime(), f)
}

func dispositionFor(contentType string) string {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err == nil && (inlineContentTypes[mediaType] ||
		strings.HasPrefix(mediaType, "audio/") || strings.HasPrefix(mediaType, "video/")) {
		return "inline"
	}
	return "attachment"
}

func contentDisposition(disp, name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r == '"' || r == '\\' || r > 0x7e {
			return '_'
		}
		return r
	}, name)
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`,
		disp, ascii, urlEncode(name))
}

func urlEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '-' || c == '_' || c == '.' || c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

func shareListItem(m meta, mine bool, slots map[string]slotSummary) map[string]any {
	shortURL, namedURL, chanURL := shareURLs(m)
	primarySlot := ""
	for k := range slots {
		if primarySlot == "" || k < primarySlot {
			primarySlot = k
		}
	}
	return map[string]any{
		"key":                m.Key,
		"name":               m.Name,
		"content_type":       detectContentType(m.Name, m.ContentType),
		"size":               m.Size,
		"rev":                m.rev(),
		"data_rev":           m.DataRev,
		"created_at":         m.CreatedAt,
		"updated_at":         m.updatedAt(),
		"lease_seconds":      m.leaseSeconds(),
		"expires_at":         m.ExpiresAt,
		"url":                shortURL,
		"url_named":          namedURL,
		"channel_url":        chanURL,
		"owner_name":         m.OwnerName,
		"visibility":         m.visibility(),
		"channel":            m.channelMode(),
		"unpack":             m.Unpack,
		"password_protected": m.PasswordHash != "",
		"slot_count":         len(slots),
		"primary_slot":       primarySlot,
		"mine":               mine,
	}
}

func list(w http.ResponseWriter, r *http.Request) {
	who, _ := authenticate(r)
	mu.Lock()
	defer mu.Unlock()
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		internalError(w, err)
		return
	}
	out := []map[string]any{}
	now := time.Now()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		key := strings.TrimSuffix(e.Name(), ".meta.json")
		m, err := readMetaUnlocked(key)
		if err != nil {
			continue
		}
		mine := ownsID(who, m.OwnerID)
		if now.After(m.ExpiresAt) || (!who.admin && !mine) {
			continue
		}
		slots := readChannelSlotsUnlocked(key)
		out = append(out, shareListItem(m, mine, slots))
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(out), "files": out})
}

func apiFile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPatch {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/api/")
	if !validKey(key) {
		http.NotFound(w, r)
		return
	}
	m, err := readMeta(key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		internalError(w, err)
		return
	}
	who, authenticated := authenticate(r)
	if !canManage(who, authenticated, m) {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodDelete {
		if err := purge(key); err != nil {
			internalError(w, err)
			return
		}
		hub.publish(key, "deleted", map[string]any{"key": key})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "key": key})
		return
	}

	var req struct {
		Visibility *string `json:"visibility"`
		Expires    *string `json:"expires"`
		Password   *string `json:"password"`
		Channel    *string `json:"channel"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "invalid json body", http.StatusBadRequest)
		return
	}
	if req.Visibility == nil && req.Expires == nil && req.Password == nil && req.Channel == nil {
		http.Error(w, "no fields to update", http.StatusBadRequest)
		return
	}
	if req.Visibility != nil && !validVisibility(*req.Visibility) {
		http.Error(w, "visibility must be public, users or private", http.StatusBadRequest)
		return
	}
	var newExpires time.Duration
	if req.Expires != nil {
		if strings.TrimSpace(*req.Expires) == "" {
			http.Error(w, "expires cannot be empty", http.StatusBadRequest)
			return
		}
		d, err := parseExpires(*req.Expires)
		if err != nil {
			http.Error(w, "invalid expires: "+err.Error(), http.StatusBadRequest)
			return
		}
		newExpires = d
	}
	if req.Channel != nil && !validChannelMode(*req.Channel) {
		http.Error(w, "channel must be ro or rw", http.StatusBadRequest)
		return
	}
	var newPwdHash string
	if req.Password != nil && *req.Password != "" {
		h, err := hashSharePassword(*req.Password)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		newPwdHash = h
	}

	now := time.Now().UTC()
	mu.Lock()
	cur, err := readMetaUnlocked(key)
	if err != nil {
		mu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		internalError(w, err)
		return
	}
	if req.Visibility != nil {
		cur.Visibility = *req.Visibility
	}
	if req.Expires != nil {
		cur.ExpiresAt = now.Add(newExpires)
		cur.LeaseSeconds = int64(newExpires.Seconds())
	}
	if req.Channel != nil {
		cur.Channel = *req.Channel
	}
	if req.Password != nil {
		cur.PasswordHash = newPwdHash
	}
	if err := writeMeta(key, cur); err != nil {
		mu.Unlock()
		internalError(w, err)
		return
	}
	slots := readChannelSlotsUnlocked(key)
	item := shareListItem(cur, ownsID(who, cur.OwnerID), slots)
	mu.Unlock()

	hub.publish(key, "updated", map[string]any{
		"key":        key,
		"visibility": cur.visibility(),
		"channel":    cur.channelMode(),
		"expires_at": cur.ExpiresAt,
	})
	item["success"] = true
	writeJSON(w, http.StatusOK, item)
}

func janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		sweep()
		sweepTokenSessions()
		if oidcLogin != nil {
			oidcLogin.sweepSessions()
		}
		<-t.C
	}
}

func sweep() {
	sweepAt(time.Now())
}

func sweepAt(now time.Time) {
	var expiredKeys []string
	mu.Lock()
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		mu.Unlock()
		log.Printf("janitor: %v", err)
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta.json") {
			continue
		}
		key := strings.TrimSuffix(e.Name(), ".meta.json")
		m, err := readMetaUnlocked(key)
		if err != nil {
			continue
		}
		if now.After(m.ExpiresAt) {
			if err := purgeUnlocked(key); err != nil {
				log.Printf("janitor purge %s: %v", key, err)
			} else {
				log.Printf("janitor: %s (%s) expired, deleted", key, m.Name)
				expiredKeys = append(expiredKeys, key)
			}
		}
	}

	tusEntries, err := os.ReadDir(tusDir)
	if err == nil {
		for _, e := range tusEntries {
			name := e.Name()
			info, err := e.Info()
			if err != nil {
				continue
			}
			if strings.HasPrefix(name, "done_") {
				if now.Sub(info.ModTime()) > time.Hour {
					_ = os.Remove(filepath.Join(tusDir, name))
				}
				continue
			}
			if id, ok := strings.CutSuffix(name, ".info"); ok {
				lastMod := info.ModTime()
				dataPath := filepath.Join(tusDir, id)
				if st, err := os.Stat(dataPath); err == nil && st.ModTime().After(lastMod) {
					lastMod = st.ModTime()
				}
				if now.Sub(lastMod) > tusUploadMaxIdle {
					_ = os.Remove(dataPath)
					_ = os.Remove(filepath.Join(tusDir, name))
				}
				continue
			}
			if _, err := os.Stat(filepath.Join(tusDir, name+".info")); errors.Is(err, os.ErrNotExist) {
				if now.Sub(info.ModTime()) > tusUploadMaxIdle {
					_ = os.Remove(filepath.Join(tusDir, name))
				}
			}
		}
	}
	mu.Unlock()

	for _, key := range expiredKeys {
		hub.publish(key, "deleted", map[string]any{"key": key})
	}
}

func purge(key string) error {
	mu.Lock()
	defer mu.Unlock()
	return purgeUnlocked(key)
}

func purgeUnlocked(key string) error {
	if !validKey(key) {
		return errors.New("invalid key")
	}
	dataErr := os.Remove(filepath.Join(dataDir, key))
	metaErr := os.Remove(filepath.Join(dataDir, key+".meta.json"))
	_ = os.RemoveAll(filepath.Join(dataDir, key+".dir"))
	_ = os.RemoveAll(filepath.Join(dataDir, key+".ch"))
	if dataErr != nil && !errors.Is(dataErr, os.ErrNotExist) {
		return dataErr
	}
	if metaErr != nil && !errors.Is(metaErr, os.ErrNotExist) {
		return metaErr
	}
	return nil
}

func writeMeta(key string, m meta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dataDir, key+".meta.json"), b, 0o644)
}

func readMeta(key string) (meta, error) {
	mu.Lock()
	defer mu.Unlock()
	return readMetaUnlocked(key)
}

func readMetaUnlocked(key string) (meta, error) {
	var m meta
	b, err := os.ReadFile(filepath.Join(dataDir, key+".meta.json"))
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func formatCompactDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int64(d/(24*time.Hour)))
	}
	if d > 0 && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int64(d/time.Hour))
	}
	if d > 0 && d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int64(d/time.Minute))
	}
	return d.String()
}

func parseDuration(s string) (time.Duration, error) {
	before, after, ok := strings.Cut(s, "d")
	if !ok {
		return time.ParseDuration(s)
	}
	if before == "" || strings.Contains(after, "d") {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	days, err := strconv.ParseUint(before, 10, 64)
	if err != nil || days > 100000 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	d := time.Duration(days) * 24 * time.Hour
	if after == "" {
		return d, nil
	}
	rest, err := time.ParseDuration(after)
	if err != nil || rest < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d + rest, nil
}

func parseExpires(s string) (time.Duration, error) {
	if s == "" {
		return defaultExpires, nil
	}
	d, err := parseDuration(s)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, errors.New("must be greater than 0")
	}
	if maxExpires > 0 && d > maxExpires {
		return 0, fmt.Errorf("exceeds maximum (%s)", maxExpires)
	}
	return d, nil
}

func newKey() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)), nil
}

func validKey(s string) bool {
	if len(s) < 6 || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func sanitizeName(s string) string {
	s = norm.NFKD.String(s)

	var ascii strings.Builder
	for _, r := range s {
		if r < 0x80 {
			ascii.WriteRune(r)
		}
	}
	s = ascii.String()

	s = strings.ReplaceAll(s, "/", " ")
	s = strings.ReplaceAll(s, "\\", " ")
	s = strings.Join(strings.Fields(s), "_")

	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		}
	}
	s = strings.Trim(b.String(), "._")
	if s == "" {
		return ""
	}
	base, _, _ := strings.Cut(s, ".")
	if windowsDeviceFiles[strings.ToUpper(base)] {
		s = "_" + s
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
