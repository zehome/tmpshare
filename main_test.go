package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testEnv struct {
	srv     *httptest.Server
	logs    *bytes.Buffer
	alice   string
	mallory string
}

func setupTestServer(t *testing.T) *testEnv {
	t.Helper()

	dir := t.TempDir()
	dataDir = filepath.Join(dir, "data")
	tusDir = filepath.Join(dataDir, "tus")
	if err := os.MkdirAll(tusDir, 0o755); err != nil {
		t.Fatal(err)
	}

	defaultExpires = time.Hour
	maxExpires = 7 * 24 * time.Hour
	maxUploadSize = 4096
	uploadToken = "admin-token"
	defaultVisibility = visibilityUsers
	behindProxy = true

	oidcLogin = &oidcAuth{
		clientID:   "tmpshare-test",
		sessionTTL: time.Hour,
		sessions: map[string]session{
			"sess-alice": {
				subject:   "alice-sub",
				user:      "alice",
				admin:     false,
				expiresAt: time.Now().Add(time.Hour),
			},
			"sess-mallory": {
				subject:   "mallory-sub",
				user:      "mallory",
				admin:     false,
				expiresAt: time.Now().Add(time.Hour),
			},
		},
	}

	mux, err := newMux()
	if err != nil {
		t.Fatal(err)
	}

	logs := &bytes.Buffer{}
	prevOut := log.Writer()
	log.SetOutput(logs)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
	})

	srv := httptest.NewServer(accessLogger(securityHeaders(mux), "http"))
	baseURL = srv.URL
	oidcLogin.redirectURL = baseURL + "/oidc/callback"
	t.Cleanup(srv.Close)

	return &testEnv{
		srv:     srv,
		logs:    logs,
		alice:   "sess-alice",
		mallory: "sess-mallory",
	}
}

func sessionReq(t *testing.T, method, urlStr, sess string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, urlStr, body)
	if err != nil {
		t.Fatal(err)
	}
	if sess != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sess})
	}
	return req
}

func TestStalledUploadDoesNotBlockDownloadsOrList(t *testing.T) {
	env := setupTestServer(t)

	putPub := sessionReq(t, http.MethodPut, env.srv.URL+"/u/hello.txt?visibility=public", env.alice, strings.NewReader("public-payload"))
	resPub, err := http.DefaultClient.Do(putPub)
	if err != nil {
		t.Fatal(err)
	}
	var up uploadResponse
	if err := json.NewDecoder(resPub.Body).Decode(&up); err != nil {
		t.Fatal(err)
	}
	_ = resPub.Body.Close()

	pr, pw := io.Pipe()
	stalledDone := make(chan struct{})
	go func() {
		defer close(stalledDone)
		reqStall := sessionReq(t, http.MethodPut, env.srv.URL+"/u/stall.bin", env.mallory, pr)
		reqStall.ContentLength = 1024
		res, _ := http.DefaultClient.Do(reqStall)
		if res != nil {
			_ = res.Body.Close()
		}
	}()
	time.Sleep(50 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	dlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, up.URLNamed, nil)
	dlRes, err := http.DefaultClient.Do(dlReq)
	if err != nil {
		t.Fatalf("download blocked by stalled upload: %v", err)
	}
	got, _ := io.ReadAll(dlRes.Body)
	_ = dlRes.Body.Close()
	if dlRes.StatusCode != http.StatusOK || string(got) != "public-payload" {
		t.Fatalf("unexpected download status=%d body=%q", dlRes.StatusCode, string(got))
	}

	listReq := sessionReq(t, http.MethodGet, env.srv.URL+"/list", env.alice, nil).WithContext(ctx)
	listRes, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("list blocked by stalled upload: %v", err)
	}
	_ = listRes.Body.Close()
	if listRes.StatusCode != http.StatusOK {
		t.Fatalf("unexpected list status=%d", listRes.StatusCode)
	}

	_ = pw.Close()
	<-stalledDone
}

func TestTusOwnershipIsolationAndFinalizePost(t *testing.T) {
	env := setupTestServer(t)

	metaHdr := fmt.Sprintf("filename %s,visibility %s",
		base64.StdEncoding.EncodeToString([]byte("secret.txt")),
		base64.StdEncoding.EncodeToString([]byte("private")),
	)
	createReq := sessionReq(t, http.MethodPost, env.srv.URL+"/files/", env.alice, nil)
	createReq.Header.Set("Tus-Resumable", "1.0.0")
	createReq.Header.Set("Upload-Length", "12")
	createReq.Header.Set("Upload-Metadata", metaHdr)
	createRes, err := http.DefaultClient.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = createRes.Body.Close()
	if createRes.StatusCode != http.StatusCreated {
		t.Fatalf("create tus status=%d", createRes.StatusCode)
	}
	loc := createRes.Header.Get("Location")
	parts := strings.Split(strings.TrimRight(loc, "/"), "/")
	tusID := parts[len(parts)-1]

	patchAlice := sessionReq(t, http.MethodPatch, env.srv.URL+"/files/"+tusID, env.alice, strings.NewReader("ALICE_"))
	patchAlice.Header.Set("Tus-Resumable", "1.0.0")
	patchAlice.Header.Set("Content-Type", "application/offset+octet-stream")
	patchAlice.Header.Set("Upload-Offset", "0")
	resPA, err := http.DefaultClient.Do(patchAlice)
	if err != nil {
		t.Fatal(err)
	}
	_ = resPA.Body.Close()

	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
		req := sessionReq(t, method, env.srv.URL+"/files/"+tusID, env.mallory, nil)
		req.Header.Set("Tus-Resumable", "1.0.0")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("mallory %s /files/%s got %d, want 404", method, tusID, res.StatusCode)
		}
	}

	patchMallory := sessionReq(t, http.MethodPatch, env.srv.URL+"/files/"+tusID, env.mallory, strings.NewReader("INJECT"))
	patchMallory.Header.Set("Tus-Resumable", "1.0.0")
	patchMallory.Header.Set("Content-Type", "application/offset+octet-stream")
	patchMallory.Header.Set("Upload-Offset", "6")
	resPM, err := http.DefaultClient.Do(patchMallory)
	if err != nil {
		t.Fatal(err)
	}
	_ = resPM.Body.Close()
	if resPM.StatusCode != http.StatusNotFound {
		t.Fatalf("mallory PATCH got %d, want 404", resPM.StatusCode)
	}

	aliceDirectGet := sessionReq(t, http.MethodGet, env.srv.URL+"/files/"+tusID, env.alice, nil)
	resADG, err := http.DefaultClient.Do(aliceDirectGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = resADG.Body.Close()
	if resADG.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("alice GET /files/{id} got %d, want 405", resADG.StatusCode)
	}

	patchAlice2 := sessionReq(t, http.MethodPatch, env.srv.URL+"/files/"+tusID, env.alice, strings.NewReader("SECRET"))
	patchAlice2.Header.Set("Tus-Resumable", "1.0.0")
	patchAlice2.Header.Set("Content-Type", "application/offset+octet-stream")
	patchAlice2.Header.Set("Upload-Offset", "6")
	resPA2, err := http.DefaultClient.Do(patchAlice2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resPA2.Body.Close()
	if resPA2.StatusCode != http.StatusNoContent {
		t.Fatalf("alice final PATCH got %d", resPA2.StatusCode)
	}

	resGetFin, err := http.DefaultClient.Do(sessionReq(t, http.MethodGet, env.srv.URL+"/finalize/"+tusID, env.alice, nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resGetFin.Body.Close()
	if resGetFin.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /finalize got %d, want 405", resGetFin.StatusCode)
	}

	csrfFin := sessionReq(t, http.MethodPost, env.srv.URL+"/finalize/"+tusID, env.alice, nil)
	csrfFin.Header.Set("Sec-Fetch-Site", "cross-site")
	resCSRFFin, err := http.DefaultClient.Do(csrfFin)
	if err != nil {
		t.Fatal(err)
	}
	_ = resCSRFFin.Body.Close()
	if resCSRFFin.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site POST /finalize got %d, want 403", resCSRFFin.StatusCode)
	}

	resMalloryFin, err := http.DefaultClient.Do(sessionReq(t, http.MethodPost, env.srv.URL+"/finalize/"+tusID, env.mallory, nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = resMalloryFin.Body.Close()
	if resMalloryFin.StatusCode != http.StatusNotFound {
		t.Fatalf("mallory POST /finalize got %d, want 404", resMalloryFin.StatusCode)
	}

	resAliceFin, err := http.DefaultClient.Do(sessionReq(t, http.MethodPost, env.srv.URL+"/finalize/"+tusID, env.alice, nil))
	if err != nil {
		t.Fatal(err)
	}
	finRaw, _ := io.ReadAll(resAliceFin.Body)
	_ = resAliceFin.Body.Close()
	if resAliceFin.StatusCode != http.StatusOK {
		t.Fatalf("alice POST /finalize got %d: %s", resAliceFin.StatusCode, string(finRaw))
	}
	if strings.Contains(string(finRaw), "owner_id") {
		t.Fatalf("finalize response leaked owner_id: %s", string(finRaw))
	}
	var fin map[string]any
	if err := json.Unmarshal(finRaw, &fin); err != nil {
		t.Fatal(err)
	}

	resReadAlice, err := http.DefaultClient.Do(sessionReq(t, http.MethodGet, fin["url_named"].(string), env.alice, nil))
	if err != nil {
		t.Fatal(err)
	}
	privContent, _ := io.ReadAll(resReadAlice.Body)
	_ = resReadAlice.Body.Close()
	if resReadAlice.StatusCode != http.StatusOK || string(privContent) != "ALICE_SECRET" {
		t.Fatalf("unexpected private file status=%d content=%q", resReadAlice.StatusCode, string(privContent))
	}
}

func TestExpiresCapDaysMultipartAndStaleTusSweep(t *testing.T) {
	env := setupTestServer(t)

	res7d, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/week.txt?expires=7d", env.alice, strings.NewReader("ok")))
	if err != nil {
		t.Fatal(err)
	}
	_ = res7d.Body.Close()
	if res7d.StatusCode != http.StatusOK {
		t.Fatalf("7d expires failed with status=%d", res7d.StatusCode)
	}

	resHuge, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/forever.txt?expires=2500000h", env.mallory, strings.NewReader("nope")))
	if err != nil {
		t.Fatal(err)
	}
	_ = resHuge.Body.Close()
	if resHuge.StatusCode != http.StatusBadRequest {
		t.Fatalf("excessive expires got %d, want 400", resHuge.StatusCode)
	}

	tusBadExp := sessionReq(t, http.MethodPost, env.srv.URL+"/files/", env.mallory, nil)
	tusBadExp.Header.Set("Tus-Resumable", "1.0.0")
	tusBadExp.Header.Set("Upload-Length", "5")
	tusBadExp.Header.Set("Upload-Metadata", "expires "+base64.StdEncoding.EncodeToString([]byte("365d")))
	resTusBadExp, err := http.DefaultClient.Do(tusBadExp)
	if err != nil {
		t.Fatal(err)
	}
	_ = resTusBadExp.Body.Close()
	if resTusBadExp.StatusCode != http.StatusBadRequest {
		t.Fatalf("tus excessive expires got %d, want 400", resTusBadExp.StatusCode)
	}

	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, err := mw.CreateFormFile("file", "ignored.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("multipart-content"))
	_ = mw.WriteField("name", "custom.txt")
	_ = mw.WriteField("expires", "2d")
	_ = mw.WriteField("visibility", "private")
	_ = mw.Close()

	mpReq := sessionReq(t, http.MethodPost, env.srv.URL+"/", env.alice, &mpBuf)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	mpRes, err := http.DefaultClient.Do(mpReq)
	if err != nil {
		t.Fatal(err)
	}
	var mpUp uploadResponse
	if err := json.NewDecoder(mpRes.Body).Decode(&mpUp); err != nil {
		t.Fatal(err)
	}
	_ = mpRes.Body.Close()
	if mpRes.StatusCode != http.StatusOK || mpUp.Name != "custom.txt" || mpUp.Visibility != "private" {
		t.Fatalf("multipart upload unexpected status=%d resp=%+v", mpRes.StatusCode, mpUp)
	}

	staleData := filepath.Join(tusDir, "staleid")
	staleInfo := filepath.Join(tusDir, "staleid.info")
	activeData := filepath.Join(tusDir, "activeid")
	activeInfo := filepath.Join(tusDir, "activeid.info")
	for _, p := range []string{staleData, staleInfo, activeData, activeInfo} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-25 * time.Hour)
	recent := time.Now().Add(-5 * time.Minute)
	_ = os.Chtimes(staleData, old, old)
	_ = os.Chtimes(staleInfo, old, old)
	_ = os.Chtimes(activeInfo, old, old)
	_ = os.Chtimes(activeData, recent, recent)

	sweepAt(time.Now())

	if _, err := os.Stat(staleData); !os.IsNotExist(err) {
		t.Fatalf("stale tus data file was not purged")
	}
	if _, err := os.Stat(staleInfo); !os.IsNotExist(err) {
		t.Fatalf("stale tus info file was not purged")
	}
	if _, err := os.Stat(activeData); err != nil {
		t.Fatalf("active tus data file was purged: %v", err)
	}
	if _, err := os.Stat(activeInfo); err != nil {
		t.Fatalf("active tus info file was purged: %v", err)
	}
}

func TestClientAddrAndLogSanitization(t *testing.T) {
	env := setupTestServer(t)

	req, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/healthz", nil)
	req.Header.Set("X-Forwarded-For", "10.9.8.7, 198.51.100.9")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	noRedir := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	cbReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/oidc/callback?state=st1&error=denied&error_description=bad%0aFORGED_ADMIN_LINE", nil)
	cbReq.AddCookie(&http.Cookie{Name: loginCookieName, Value: "state=st1"})
	cbRes, err := noRedir.Do(cbReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cbRes.Body.Close()

	logText := env.logs.String()
	if !strings.Contains(logText, "198.51.100.9 http GET /healthz") {
		t.Fatalf("expected rightmost XFF IP in logs, got:\n%s", logText)
	}
	if strings.Contains(logText, "10.9.8.7 http GET /healthz") {
		t.Fatalf("spoofed leftmost XFF IP was trusted:\n%s", logText)
	}
	for line := range strings.SplitSeq(logText, "\n") {
		if strings.HasPrefix(line, "FORGED_ADMIN_LINE") {
			t.Fatalf("newline log injection succeeded:\n%s", logText)
		}
	}
}
