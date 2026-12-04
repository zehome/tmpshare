package main

import (
	"archive/zip"
	"bufio"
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
	"net/url"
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
	maxUploadSize = 65536
	uploadToken = "admin-token"
	defaultVisibility = visibilityUsers
	behindProxy = true
	contentBaseURL = ""
	resetAuthStateForTests()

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

func buildTestZip(t *testing.T, files map[string]string, comment string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := zw.SetComment(comment); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInPlaceRevisionsAndTusReplace(t *testing.T) {
	env := setupTestServer(t)

	putV1 := sessionReq(t, http.MethodPut, env.srv.URL+"/u/doc.html?visibility=users&channel=rw", env.alice, strings.NewReader("<h1>v1</h1>"))
	resV1, err := http.DefaultClient.Do(putV1)
	if err != nil {
		t.Fatal(err)
	}
	var up1 uploadResponse
	if err := json.NewDecoder(resV1.Body).Decode(&up1); err != nil {
		t.Fatal(err)
	}
	_ = resV1.Body.Close()
	if resV1.StatusCode != http.StatusOK || up1.Rev != 1 || up1.Channel != "rw" {
		t.Fatalf("unexpected v1 response: status=%d up=%+v", resV1.StatusCode, up1)
	}

	getV1, err := http.DefaultClient.Do(sessionReq(t, http.MethodGet, up1.URLNamed, env.mallory, nil))
	if err != nil {
		t.Fatal(err)
	}
	bodyV1, _ := io.ReadAll(getV1.Body)
	_ = getV1.Body.Close()
	if getV1.StatusCode != http.StatusOK || string(bodyV1) != "<h1>v1</h1>" {
		t.Fatalf("unexpected v1 body=%q status=%d", string(bodyV1), getV1.StatusCode)
	}
	if !strings.HasPrefix(getV1.Header.Get("Content-Disposition"), "inline;") {
		t.Fatalf("expected inline disposition for html, got %q", getV1.Header.Get("Content-Disposition"))
	}
	if getV1.Header.Get("ETag") != `"r1"` || !strings.Contains(getV1.Header.Get("Link"), "/ch/"+up1.Key) {
		t.Fatalf("missing revision/channel headers: ETag=%q Link=%q", getV1.Header.Get("ETag"), getV1.Header.Get("Link"))
	}
	if !strings.Contains(getV1.Header.Get("Content-Security-Policy"), "/ch/"+up1.Key) {
		t.Fatalf("expected scoped CSP on html share, got %q", getV1.Header.Get("Content-Security-Policy"))
	}

	malloryRev := sessionReq(t, http.MethodPut, env.srv.URL+"/u/"+up1.Key+"/doc.html", env.mallory, strings.NewReader("<h1>hijack</h1>"))
	resMal, err := http.DefaultClient.Do(malloryRev)
	if err != nil {
		t.Fatal(err)
	}
	_ = resMal.Body.Close()
	if resMal.StatusCode != http.StatusNotFound {
		t.Fatalf("mallory replace got %d, want 404", resMal.StatusCode)
	}

	aliceRev := sessionReq(t, http.MethodPut, env.srv.URL+"/u/"+up1.Key+"/doc.html", env.alice, strings.NewReader("<h1>v2</h1>"))
	resV2, err := http.DefaultClient.Do(aliceRev)
	if err != nil {
		t.Fatal(err)
	}
	var up2 uploadResponse
	if err := json.NewDecoder(resV2.Body).Decode(&up2); err != nil {
		t.Fatal(err)
	}
	_ = resV2.Body.Close()
	if resV2.StatusCode != http.StatusOK || up2.Key != up1.Key || up2.Rev != 2 || up2.Channel != "rw" {
		t.Fatalf("unexpected v2 response: status=%d up=%+v", resV2.StatusCode, up2)
	}

	metaHdr := fmt.Sprintf("filename %s,replace %s",
		base64.StdEncoding.EncodeToString([]byte("doc.html")),
		base64.StdEncoding.EncodeToString([]byte(up1.Key)),
	)
	tusCreate := sessionReq(t, http.MethodPost, env.srv.URL+"/files/", env.alice, nil)
	tusCreate.Header.Set("Tus-Resumable", "1.0.0")
	tusCreate.Header.Set("Upload-Length", "11")
	tusCreate.Header.Set("Upload-Metadata", metaHdr)
	resCreate, err := http.DefaultClient.Do(tusCreate)
	if err != nil {
		t.Fatal(err)
	}
	_ = resCreate.Body.Close()
	if resCreate.StatusCode != http.StatusCreated {
		t.Fatalf("tus replace create status=%d", resCreate.StatusCode)
	}
	locParts := strings.Split(strings.TrimRight(resCreate.Header.Get("Location"), "/"), "/")
	tusID := locParts[len(locParts)-1]

	tusPatch := sessionReq(t, http.MethodPatch, env.srv.URL+"/files/"+tusID, env.alice, strings.NewReader("<h1>v3</h1>"))
	tusPatch.Header.Set("Tus-Resumable", "1.0.0")
	tusPatch.Header.Set("Content-Type", "application/offset+octet-stream")
	tusPatch.Header.Set("Upload-Offset", "0")
	resPatch, err := http.DefaultClient.Do(tusPatch)
	if err != nil {
		t.Fatal(err)
	}
	_ = resPatch.Body.Close()

	resFin, err := http.DefaultClient.Do(sessionReq(t, http.MethodPost, env.srv.URL+"/finalize/"+tusID, env.alice, nil))
	if err != nil {
		t.Fatal(err)
	}
	var fin finalizedUpload
	if err := json.NewDecoder(resFin.Body).Decode(&fin); err != nil {
		t.Fatal(err)
	}
	_ = resFin.Body.Close()
	if resFin.StatusCode != http.StatusOK || fin.Key != up1.Key || fin.Rev != 3 {
		t.Fatalf("unexpected tus finalize replace: status=%d fin=%+v", resFin.StatusCode, fin)
	}

	getV3, err := http.DefaultClient.Do(sessionReq(t, http.MethodGet, up1.URLNamed, env.mallory, nil))
	if err != nil {
		t.Fatal(err)
	}
	bodyV3, _ := io.ReadAll(getV3.Body)
	_ = getV3.Body.Close()
	if string(bodyV3) != "<h1>v3</h1>" || getV3.Header.Get("ETag") != `"r3"` {
		t.Fatalf("unexpected v3 content=%q ETag=%q", string(bodyV3), getV3.Header.Get("ETag"))
	}
}

func TestZipUnpackStripRootAndDownloadRaw(t *testing.T) {
	env := setupTestServer(t)

	archive := buildTestZip(t, map[string]string{
		"bundle-root/guide.html":         "<!doctype html><title>Guide</title>",
		"bundle-root/mockups/login.html": "<!doctype html><title>Login</title>",
		"bundle-root/mockups/app.css":    "body { margin: 0; }",
	}, "")
	putZip := sessionReq(t, http.MethodPut, env.srv.URL+"/u/bundle.zip?unpack=1&visibility=public", env.alice, bytes.NewReader(archive))
	resZip, err := http.DefaultClient.Do(putZip)
	if err != nil {
		t.Fatal(err)
	}
	var up uploadResponse
	if err := json.NewDecoder(resZip.Body).Decode(&up); err != nil {
		t.Fatal(err)
	}
	_ = resZip.Body.Close()
	if resZip.StatusCode != http.StatusOK || !up.Unpack {
		t.Fatalf("unpack upload failed: status=%d up=%+v", resZip.StatusCode, up)
	}

	resEntry, err := http.Get(env.srv.URL + "/" + up.Key)
	if err != nil {
		t.Fatal(err)
	}
	entryBytes, _ := io.ReadAll(resEntry.Body)
	_ = resEntry.Body.Close()
	if resEntry.StatusCode != http.StatusOK || !strings.Contains(string(entryBytes), "<title>Guide</title>") {
		t.Fatalf("unexpected unpacked entry status=%d body=%q", resEntry.StatusCode, string(entryBytes))
	}
	if !strings.Contains(resEntry.Header.Get("Content-Security-Policy"), "'wasm-unsafe-eval'") {
		t.Fatalf("expected wasm-unsafe-eval in unpacked html CSP, got %q", resEntry.Header.Get("Content-Security-Policy"))
	}

	resSub, err := http.Get(env.srv.URL + "/" + up.Key + "/mockups/app.css")
	if err != nil {
		t.Fatal(err)
	}
	subBytes, _ := io.ReadAll(resSub.Body)
	_ = resSub.Body.Close()
	if resSub.StatusCode != http.StatusOK || string(subBytes) != "body { margin: 0; }" || !strings.HasPrefix(resSub.Header.Get("Content-Type"), "text/css") {
		t.Fatalf("unexpected unpacked css status=%d ct=%q body=%q", resSub.StatusCode, resSub.Header.Get("Content-Type"), string(subBytes))
	}

	resRaw, err := http.Get(env.srv.URL + "/" + up.Key + "?download=1")
	if err != nil {
		t.Fatal(err)
	}
	rawBytes, _ := io.ReadAll(resRaw.Body)
	_ = resRaw.Body.Close()
	if resRaw.StatusCode != http.StatusOK || !bytes.Equal(rawBytes, archive) || !strings.HasPrefix(resRaw.Header.Get("Content-Disposition"), "attachment;") {
		t.Fatalf("unexpected raw zip download status=%d disp=%q len=%d", resRaw.StatusCode, resRaw.Header.Get("Content-Disposition"), len(rawBytes))
	}

	badZip := buildTestZip(t, map[string]string{"../escape.txt": "nope"}, "")
	resBad, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/bad.zip?unpack=1", env.alice, bytes.NewReader(badZip)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resBad.Body.Close()
	if resBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("unsafe zip got %d, want 400", resBad.StatusCode)
	}
}

func TestMd2htmlZipUnpacksByDefault(t *testing.T) {
	env := setupTestServer(t)
	upload := func(name, query string, archive []byte) uploadResponse {
		t.Helper()
		res, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/"+name+query, env.alice, bytes.NewReader(archive)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var up uploadResponse
		if err := json.NewDecoder(res.Body).Decode(&up); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("upload %s%s: status=%d err=%v", name, query, res.StatusCode, err)
		}
		return up
	}
	pages := map[string]string{
		"doc/doc.html":        "<!doctype html><title>Doc</title>",
		"doc/doc-allege.html": "<!doctype html><title>Allege</title>",
	}
	md2html := buildTestZip(t, pages, `{"generator":"bm-md2html","entry":"doc/doc.html"}`)

	up := upload("doc.zip", "?visibility=public", md2html)
	if !up.Unpack || !strings.HasSuffix(up.URLNamed, "/"+up.Key+"/doc.html") {
		t.Fatalf("bm-md2html zip: unpack=%v url_named=%q", up.Unpack, up.URLNamed)
	}
	res, err := http.Get(env.srv.URL + "/" + up.Key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if !strings.Contains(string(body), "<title>Doc</title>") {
		t.Fatalf("bm-md2html zip entry: status=%d body=%q", res.StatusCode, string(body))
	}

	if up := upload("doc.zip", "?unpack=0", md2html); up.Unpack {
		t.Fatal("unpack=0 unpacked a bm-md2html zip")
	}
	if up := upload("other.zip", "", buildTestZip(t, pages, "")); up.Unpack {
		t.Fatal("a zip without the bm-md2html comment was unpacked without unpack=1")
	}
}

func TestChannelSlotsLongPollAndSSE(t *testing.T) {
	env := setupTestServer(t)

	resUp, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/review.html?visibility=users", env.alice, strings.NewReader("<p>doc</p>")))
	if err != nil {
		t.Fatal(err)
	}
	var up uploadResponse
	_ = json.NewDecoder(resUp.Body).Decode(&up)
	_ = resUp.Body.Close()

	resForbiddenSlot, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/ch/"+up.Key+"/data/comments.yaml", env.mallory, strings.NewReader("comments: []\n")))
	if err != nil {
		t.Fatal(err)
	}
	_ = resForbiddenSlot.Body.Close()
	if resForbiddenSlot.StatusCode != http.StatusForbidden {
		t.Fatalf("mallory write on ro channel got %d, want 403", resForbiddenSlot.StatusCode)
	}

	patchReq := sessionReq(t, http.MethodPatch, env.srv.URL+"/api/"+up.Key, env.alice, strings.NewReader(`{"channel":"rw","expires":"48h"}`))
	patchReq.Header.Set("Content-Type", "application/json")
	resPatch, err := http.DefaultClient.Do(patchReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resPatch.Body.Close()
	if resPatch.StatusCode != http.StatusOK {
		t.Fatalf("patch channel=rw failed with %d", resPatch.StatusCode)
	}

	resWrite1, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/ch/"+up.Key+"/data/comments.yaml", env.mallory, strings.NewReader("document: review.md\n")))
	if err != nil {
		t.Fatal(err)
	}
	_ = resWrite1.Body.Close()
	if resWrite1.StatusCode != http.StatusOK {
		t.Fatalf("mallory write on rw channel failed with %d", resWrite1.StatusCode)
	}

	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq := sessionReq(t, http.MethodGet, env.srv.URL+"/ch/"+up.Key+"/events", env.alice, nil).WithContext(sseCtx)
	sseRes, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseRes.Body.Close()
	sseReader := bufio.NewReader(sseRes.Body)
	firstLine, err := sseReader.ReadString('\n')
	if err != nil || strings.TrimSpace(firstLine) != "event: state" {
		t.Fatalf("expected initial SSE event: state, got %q err=%v", firstLine, err)
	}

	waitCh := make(chan map[string]any, 1)
	go func() {
		wReq := sessionReq(t, http.MethodGet, env.srv.URL+"/ch/"+up.Key+"?wait_data=1&timeout=4s", env.alice, nil)
		wRes, wErr := http.DefaultClient.Do(wReq)
		if wErr != nil {
			waitCh <- nil
			return
		}
		defer wRes.Body.Close()
		var state map[string]any
		_ = json.NewDecoder(wRes.Body).Decode(&state)
		waitCh <- state
	}()

	time.Sleep(40 * time.Millisecond)
	resWrite2, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/ch/"+up.Key+"/data/comments.yaml", env.mallory, strings.NewReader("finished: true\n")))
	if err != nil {
		t.Fatal(err)
	}
	_ = resWrite2.Body.Close()

	state := <-waitCh
	if state == nil || int64(state["data_rev"].(float64)) != 2 || int64(state["rev"].(float64)) != 1 {
		t.Fatalf("unexpected long-poll state: %+v", state)
	}

	sawDataEvent := false
	for range 10 {
		line, rerr := sseReader.ReadString('\n')
		if rerr != nil {
			break
		}
		if strings.TrimSpace(line) == "event: data" {
			sawDataEvent = true
			break
		}
	}
	if !sawDataEvent {
		t.Fatalf("did not receive SSE event: data")
	}

	resSlot, err := http.DefaultClient.Do(sessionReq(t, http.MethodGet, env.srv.URL+"/ch/"+up.Key+"/data/comments.yaml", env.alice, nil))
	if err != nil {
		t.Fatal(err)
	}
	slotBody, _ := io.ReadAll(resSlot.Body)
	_ = resSlot.Body.Close()
	if string(slotBody) != "finished: true\n" {
		t.Fatalf("unexpected slot content=%q", string(slotBody))
	}
}

func TestPasswordProtectionPatchAndTokenSessionCookie(t *testing.T) {
	env := setupTestServer(t)

	badLogin, err := http.Post(env.srv.URL+"/auth", "application/json", strings.NewReader(`{"token":"wrong"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = badLogin.Body.Close()
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad token login got %d, want 401", badLogin.StatusCode)
	}

	goodLogin, err := http.Post(env.srv.URL+"/auth", "application/json", strings.NewReader(`{"token":"admin-token"}`))
	if err != nil {
		t.Fatal(err)
	}
	var authPayload map[string]any
	_ = json.NewDecoder(goodLogin.Body).Decode(&authPayload)
	_ = goodLogin.Body.Close()
	if goodLogin.StatusCode != http.StatusOK || authPayload["max_expires"] != "7d" {
		t.Fatalf("valid token login got %d payload=%+v", goodLogin.StatusCode, authPayload)
	}
	var tokCookie *http.Cookie
	for _, c := range goodLogin.Cookies() {
		if c.Name == tokenCookieName {
			tokCookie = c
		}
	}
	if tokCookie == nil || !tokCookie.HttpOnly {
		t.Fatalf("missing HttpOnly token session cookie: %+v", tokCookie)
	}

	authedListReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/list", nil)
	authedListReq.AddCookie(tokCookie)
	resListCookie, err := http.DefaultClient.Do(authedListReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resListCookie.Body.Close()
	if resListCookie.StatusCode != http.StatusOK {
		t.Fatalf("token cookie /list got %d, want 200", resListCookie.StatusCode)
	}

	logoutReq, _ := http.NewRequest(http.MethodPost, env.srv.URL+"/auth/logout", nil)
	logoutReq.AddCookie(tokCookie)
	resLogout, err := http.DefaultClient.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resLogout.Body.Close()

	afterLogoutReq, _ := http.NewRequest(http.MethodGet, env.srv.URL+"/list", nil)
	afterLogoutReq.AddCookie(tokCookie)
	resAfterLogout, err := http.DefaultClient.Do(afterLogoutReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resAfterLogout.Body.Close()
	if resAfterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token cookie /list got %d, want 401", resAfterLogout.StatusCode)
	}

	resUp, err := http.DefaultClient.Do(sessionReq(t, http.MethodPut, env.srv.URL+"/u/secret.txt?visibility=public", env.alice, strings.NewReader("classified")))
	if err != nil {
		t.Fatal(err)
	}
	var up uploadResponse
	_ = json.NewDecoder(resUp.Body).Decode(&up)
	_ = resUp.Body.Close()

	patchPwd := sessionReq(t, http.MethodPatch, env.srv.URL+"/api/"+up.Key, env.alice, strings.NewReader(`{"password":"correct-horse","expires":"2d"}`))
	patchPwd.Header.Set("Content-Type", "application/json")
	resPatchPwd, err := http.DefaultClient.Do(patchPwd)
	if err != nil {
		t.Fatal(err)
	}
	patchBody, _ := io.ReadAll(resPatchPwd.Body)
	_ = resPatchPwd.Body.Close()
	if resPatchPwd.StatusCode != http.StatusOK || strings.Contains(string(patchBody), "password_hash") || strings.Contains(string(patchBody), "correct-horse") {
		t.Fatalf("unexpected patch password response status=%d body=%s", resPatchPwd.StatusCode, string(patchBody))
	}

	resPrompt, err := http.Get(up.URLNamed)
	if err != nil {
		t.Fatal(err)
	}
	promptHTML, _ := io.ReadAll(resPrompt.Body)
	_ = resPrompt.Body.Close()
	if resPrompt.StatusCode != http.StatusUnauthorized || !strings.Contains(string(promptHTML), "Partage protégé par mot de passe") {
		t.Fatalf("expected 401 HTML unlock prompt, got status=%d body=%q", resPrompt.StatusCode, string(promptHTML))
	}

	hdrReq, _ := http.NewRequest(http.MethodGet, up.URLNamed, nil)
	hdrReq.Header.Set("X-Share-Password", "correct-horse")
	resHdr, err := http.DefaultClient.Do(hdrReq)
	if err != nil {
		t.Fatal(err)
	}
	hdrBody, _ := io.ReadAll(resHdr.Body)
	_ = resHdr.Body.Close()
	if resHdr.StatusCode != http.StatusOK || string(hdrBody) != "classified" {
		t.Fatalf("header password unlock failed status=%d body=%q", resHdr.StatusCode, string(hdrBody))
	}

	noRedir := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	form := url.Values{"password": {"correct-horse"}, "next": {"/" + up.Key + "/secret.txt"}}
	resUnlock, err := noRedir.PostForm(env.srv.URL+"/"+up.Key+"/unlock", form)
	if err != nil {
		t.Fatal(err)
	}
	_ = resUnlock.Body.Close()
	if resUnlock.StatusCode != http.StatusSeeOther {
		t.Fatalf("unlock form status=%d, want 303", resUnlock.StatusCode)
	}
	var unlockCookie *http.Cookie
	for _, c := range resUnlock.Cookies() {
		if c.Name == unlockCookieName {
			unlockCookie = c
		}
	}
	if unlockCookie == nil || !unlockCookie.HttpOnly {
		t.Fatalf("missing HttpOnly unlock cookie: %+v", unlockCookie)
	}

	cookieGet, _ := http.NewRequest(http.MethodGet, up.URLNamed, nil)
	cookieGet.AddCookie(unlockCookie)
	resCookieGet, err := http.DefaultClient.Do(cookieGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = resCookieGet.Body.Close()
	if resCookieGet.StatusCode != http.StatusOK {
		t.Fatalf("unlocked cookie GET status=%d, want 200", resCookieGet.StatusCode)
	}

	rotatePwd := sessionReq(t, http.MethodPatch, env.srv.URL+"/api/"+up.Key, env.alice, strings.NewReader(`{"password":"new-password"}`))
	rotatePwd.Header.Set("Content-Type", "application/json")
	resRot, err := http.DefaultClient.Do(rotatePwd)
	if err != nil {
		t.Fatal(err)
	}
	_ = resRot.Body.Close()

	staleGet, _ := http.NewRequest(http.MethodGet, up.URLNamed, nil)
	staleGet.AddCookie(unlockCookie)
	resStale, err := http.DefaultClient.Do(staleGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = resStale.Body.Close()
	if resStale.StatusCode != http.StatusUnauthorized {
		t.Fatalf("stale unlock cookie after password rotation got %d, want 401", resStale.StatusCode)
	}

	clearPwd := sessionReq(t, http.MethodPatch, env.srv.URL+"/api/"+up.Key, env.alice, strings.NewReader(`{"password":""}`))
	clearPwd.Header.Set("Content-Type", "application/json")
	resClear, err := http.DefaultClient.Do(clearPwd)
	if err != nil {
		t.Fatal(err)
	}
	_ = resClear.Body.Close()

	resOpen, err := http.Get(up.URLNamed)
	if err != nil {
		t.Fatal(err)
	}
	_ = resOpen.Body.Close()
	if resOpen.StatusCode != http.StatusOK {
		t.Fatalf("cleared password GET got %d, want 200", resOpen.StatusCode)
	}
}

func TestIndexAssetCacheBusting(t *testing.T) {
	env := setupTestServer(t)

	resIdx, err := http.Get(env.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	idxBody, _ := io.ReadAll(resIdx.Body)
	_ = resIdx.Body.Close()
	wantScript := "/vendor/app.js?v=" + assetVersion
	if !strings.Contains(string(idxBody), wantScript) {
		t.Fatalf("expected cache-busted %q in index.html", wantScript)
	}

	resVer, err := http.Get(env.srv.URL + wantScript)
	if err != nil {
		t.Fatal(err)
	}
	_ = resVer.Body.Close()
	if resVer.StatusCode != http.StatusOK || !strings.Contains(resVer.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control on versioned asset, got %q", resVer.Header.Get("Cache-Control"))
	}

	resUnver, err := http.Get(env.srv.URL + "/vendor/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_ = resUnver.Body.Close()
	if resUnver.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("expected no-cache on unversioned asset, got %q", resUnver.Header.Get("Cache-Control"))
	}
}
