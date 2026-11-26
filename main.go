package main

import (
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/base32"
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
	"application/pdf": true,
	"image/avif":      true,
	"image/gif":       true,
	"image/jpeg":      true,
	"image/png":       true,
	"image/webp":      true,
	"text/plain":      true,
}

const (
	indexCSP = "default-src 'self'; style-src 'self' 'unsafe-inline'; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	uploadReadTimeout = 60 * time.Second
	tusUploadMaxIdle  = 24 * time.Hour
	defaultMaxExpires = 30 * 24 * time.Hour
)

type meta struct {
	Key         string    `json:"key"`
	Name        string    `json:"name"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	OwnerID     string    `json:"owner_id,omitempty"`
	OwnerName   string    `json:"owner_name,omitempty"`
	Visibility  string    `json:"visibility,omitempty"`
}

type uploadResponse struct {
	Success    bool      `json:"success"`
	Key        string    `json:"key"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	URL        string    `json:"url"`
	URLNamed   string    `json:"url_named"`
	ExpiresAt  time.Time `json:"expires_at"`
	Visibility string    `json:"visibility"`
}

var (
	dataDir        string
	tusDir         string
	baseURL        string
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

	mu sync.Mutex
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	dataDir = envOr("DATA_DIR", "./data")
	tusDir = filepath.Join(dataDir, "tus")
	baseURL = strings.TrimRight(envOr("BASE_URL", "http://localhost:8080"), "/")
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
	mux.HandleFunc("/finalize/", authed(finalize))
	mux.HandleFunc("/api/", authed(apiFile))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"version": buildVersion})
	})
	mux.HandleFunc("/auth", authStatus)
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
	case p == "/" && r.Method == http.MethodGet:
		serveIndex(w, r)
	case p == "/" && r.Method == http.MethodPost:
		authed(uploadMultipart)(w, r)
	default:
		rest := strings.TrimPrefix(p, "/")
		key, _, _ := strings.Cut(rest, "/")
		if !validKey(key) {
			http.NotFound(w, r)
			return
		}
		download(w, r, key)
	}
}

func serveIndex(w http.ResponseWriter, _ *http.Request) {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		internalError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Content-Security-Policy", indexCSP)
	_, _ = w.Write(b)
}

func serveAssets(fileServer http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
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
	w.Header().Set("Cache-Control", "public, max-age=86400")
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

func upload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := sanitizeName(strings.TrimPrefix(r.URL.Path, "/u/"))
	if name == "" {
		http.Error(w, "missing file name, use PUT /u/{name}", http.StatusBadRequest)
		return
	}

	expires, err := parseExpires(r.URL.Query().Get("expires"))
	if err != nil {
		http.Error(w, "invalid expires: "+err.Error(), http.StatusBadRequest)
		return
	}
	visibility, err := parseVisibility(r.URL.Query().Get("visibility"))
	if err != nil {
		http.Error(w, "invalid visibility: "+err.Error(), http.StatusBadRequest)
		return
	}

	body := newBodyReader(w, r.Body)
	defer body.Close()

	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}

	resp, err := store(newMeta(r, name, ct, visibility), body, expires)
	if err != nil {
		uploadError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func uploadMultipart(w http.ResponseWriter, r *http.Request) {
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
		formExpires  string
		formVis      string
	)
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
		case "name", "expires", "visibility":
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
			switch part.FormName() {
			case "name":
				formName = string(b)
			case "expires":
				formExpires = string(b)
			case "visibility":
				formVis = string(b)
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
	expires, err := parseExpires(formExpires)
	if err != nil {
		http.Error(w, "invalid expires: "+err.Error(), http.StatusBadRequest)
		return
	}
	visibility, err := parseVisibility(formVis)
	if err != nil {
		http.Error(w, "invalid visibility: "+err.Error(), http.StatusBadRequest)
		return
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	resp, err := commitUpload(tmpPath, size, newMeta(r, name, ct, visibility), expires)
	if err != nil {
		uploadError(w, err)
		return
	}
	tmpPath = ""
	writeJSON(w, http.StatusOK, resp)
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
	visibility, err := parseVisibility(evt.Upload.MetaData["visibility"])
	if err != nil {
		return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
			tushandler.NewError("ERR_INVALID_VISIBILITY", "invalid visibility: "+err.Error(), http.StatusBadRequest)
	}
	if rawExpires := evt.Upload.MetaData["expires"]; rawExpires != "" {
		if _, err := parseExpires(rawExpires); err != nil {
			return tushandler.HTTPResponse{}, tushandler.FileInfoChanges{},
				tushandler.NewError("ERR_INVALID_EXPIRES", "invalid expires: "+err.Error(), http.StatusBadRequest)
		}
	}
	who, _ := authenticate(&http.Request{Header: evt.HTTPRequest.Header})
	metaData := tushandler.MetaData{"visibility": visibility, "owner_id": who.id, "owner_name": who.name}
	for _, k := range []string{"filename", "filetype", "expires"} {
		if v, ok := evt.Upload.MetaData[k]; ok {
			metaData[k] = v
		}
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
	Key        string    `json:"key"`
	Name       string    `json:"name"`
	URL        string    `json:"url"`
	URLNamed   string    `json:"url_named"`
	ExpiresAt  time.Time `json:"expires_at"`
	Size       int64     `json:"size"`
	Visibility string    `json:"visibility"`
	OwnerID    string    `json:"owner_id,omitempty"`
}

func finalizeTus(info tushandler.FileInfo) (tushandler.HTTPResponse, error) {
	name := sanitizeName(info.MetaData["filename"])
	if name == "" {
		name = "upload.bin"
	}
	expires, err := parseExpires(info.MetaData["expires"])
	if err != nil {
		expires = defaultExpires
	}
	ct := info.MetaData["filetype"]
	if ct == "" {
		ct = "application/octet-stream"
	}
	visibility, err := parseVisibility(info.MetaData["visibility"])
	if err != nil {
		visibility = defaultVisibility
	}

	mu.Lock()
	defer mu.Unlock()

	key, err := newKey()
	if err != nil {
		return tushandler.HTTPResponse{}, err
	}

	src := filepath.Join(tusDir, info.ID)
	dst := filepath.Join(dataDir, key)
	if err := os.Rename(src, dst); err != nil {
		return tushandler.HTTPResponse{}, fmt.Errorf("rename: %w", err)
	}
	_ = os.Remove(filepath.Join(tusDir, info.ID+".info"))

	now := time.Now().UTC()
	m := meta{
		Key: key, Name: name, ContentType: ct,
		Size: info.Size, CreatedAt: now, ExpiresAt: now.Add(expires),
		OwnerID: info.MetaData["owner_id"], OwnerName: info.MetaData["owner_name"], Visibility: visibility,
	}
	if err := writeMeta(key, m); err != nil {
		_ = os.Remove(dst)
		return tushandler.HTTPResponse{}, err
	}

	mapPath := filepath.Join(tusDir, "done_"+info.ID+".json")
	mapData, _ := json.Marshal(finalizedUpload{
		Key:        key,
		Name:       name,
		URL:        fmt.Sprintf("%s/%s", baseURL, key),
		URLNamed:   fmt.Sprintf("%s/%s/%s", baseURL, key, urlEncode(name)),
		ExpiresAt:  m.ExpiresAt,
		Size:       info.Size,
		Visibility: m.Visibility,
		OwnerID:    m.OwnerID,
	})
	if err := os.WriteFile(mapPath, mapData, 0o600); err != nil {
		log.Printf("finalize: write mapping: %v", err)
	}

	return tushandler.HTTPResponse{
		Header: tushandler.HTTPHeader{
			"X-Tmpshare-Key": key,
			"X-Tmpshare-URL": fmt.Sprintf("%s/%s", baseURL, key),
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

func newMeta(r *http.Request, name, contentType, visibility string) meta {
	who, _ := authenticate(r)
	return meta{Name: name, ContentType: contentType, OwnerID: who.id, OwnerName: who.name, Visibility: visibility}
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

func commitUpload(tmpPath string, size int64, m meta, expires time.Duration) (*uploadResponse, error) {
	mu.Lock()
	defer mu.Unlock()

	key, err := newKey()
	if err != nil {
		return nil, err
	}
	m.Key = key
	dataPath := filepath.Join(dataDir, key)
	if err := os.Rename(tmpPath, dataPath); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	m.Size, m.CreatedAt, m.ExpiresAt = size, now, now.Add(expires)
	if err := writeMeta(key, m); err != nil {
		_ = os.Remove(dataPath)
		return nil, err
	}
	return &uploadResponse{
		Success:    true,
		Key:        key,
		Name:       m.Name,
		Size:       size,
		URL:        fmt.Sprintf("%s/%s", baseURL, key),
		URLNamed:   fmt.Sprintf("%s/%s/%s", baseURL, key, urlEncode(m.Name)),
		ExpiresAt:  m.ExpiresAt,
		Visibility: m.Visibility,
	}, nil
}

func store(m meta, body io.Reader, expires time.Duration) (*uploadResponse, error) {
	tmpPath, n, err := writeTempUpload(body)
	if err != nil {
		return nil, err
	}
	resp, err := commitUpload(tmpPath, n, m, expires)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return resp, nil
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

	expected := "/" + m.Key
	if r.URL.Path == expected || r.URL.Path == expected+"/" {
		http.Redirect(w, r, expected+"/"+urlEncode(m.Name), http.StatusFound)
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

	w.Header().Set("Content-Type", m.ContentType)
	w.Header().Set("Content-Disposition", contentDisposition(dispositionFor(m.ContentType), m.Name))
	if m.visibility() != visibilityPublic {
		w.Header().Set("Cache-Control", "private")
	}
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
		out = append(out, map[string]any{
			"key":        m.Key,
			"name":       m.Name,
			"size":       m.Size,
			"created_at": m.CreatedAt,
			"expires_at": m.ExpiresAt,
			"url":        fmt.Sprintf("%s/%s", baseURL, m.Key),
			"url_named":  fmt.Sprintf("%s/%s/%s", baseURL, m.Key, urlEncode(m.Name)),
			"owner_name": m.OwnerName,
			"visibility": m.visibility(),
			"mine":       mine,
		})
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
	if who, authenticated := authenticate(r); !canManage(who, authenticated, m) {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodDelete {
		if err := purge(key); err != nil {
			internalError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "key": key})
		return
	}

	var req struct {
		Visibility string `json:"visibility"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || !validVisibility(req.Visibility) {
		http.Error(w, "visibility must be public, users or private", http.StatusBadRequest)
		return
	}
	if err := updateVisibility(key, req.Visibility); err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "key": key, "visibility": req.Visibility})
}

func updateVisibility(key, visibility string) error {
	mu.Lock()
	defer mu.Unlock()
	m, err := readMetaUnlocked(key)
	if err != nil {
		return err
	}
	m.Visibility = visibility
	return writeMeta(key, m)
}

func janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		sweep()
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
	mu.Lock()
	defer mu.Unlock()

	entries, err := os.ReadDir(dataDir)
	if err != nil {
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
			}
		}
	}

	tusEntries, err := os.ReadDir(tusDir)
	if err != nil {
		return
	}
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
