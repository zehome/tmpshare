package main

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	maxZipEntries          = 2000
	defaultMaxUnpackedSize = 1 << 30
)

var extensionContentTypes = map[string]string{
	".avif":  "image/avif",
	".css":   "text/css; charset=utf-8",
	".gif":   "image/gif",
	".htm":   "text/html; charset=utf-8",
	".html":  "text/html; charset=utf-8",
	".jpeg":  "image/jpeg",
	".jpg":   "image/jpeg",
	".js":    "text/javascript; charset=utf-8",
	".json":  "application/json; charset=utf-8",
	".md":    "text/markdown; charset=utf-8",
	".mjs":   "text/javascript; charset=utf-8",
	".pdf":   "application/pdf",
	".png":   "image/png",
	".svg":   "image/svg+xml",
	".txt":   "text/plain; charset=utf-8",
	".webp":  "image/webp",
	".woff2": "font/woff2",
	".yaml":  "application/yaml; charset=utf-8",
	".yml":   "application/yaml; charset=utf-8",
	".zip":   "application/zip",
}

func detectContentType(name, provided string) string {
	trimmed := strings.TrimSpace(provided)
	if trimmed != "" && trimmed != "application/octet-stream" {
		return trimmed
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ct, ok := extensionContentTypes[ext]; ok {
		return ct
	}
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

func parseBoolFlag(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func maxUnpackedBytes() int64 {
	if maxUploadSize > 0 {
		return max(maxUploadSize*4, 16<<20)
	}
	return defaultMaxUnpackedSize
}

// md2htmlEntry returns the page that a bm-md2html archive names in its comment, or "" for another archive.
func md2htmlEntry(comment string) string {
	var c struct {
		Generator string `json:"generator"`
		Entry     string `json:"entry"`
	}
	if json.Unmarshal([]byte(comment), &c) != nil || c.Generator != "bm-md2html" {
		return ""
	}
	return c.Entry
}

func isMd2htmlZip(zipPath string) bool {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false
	}
	defer zr.Close()
	return md2htmlEntry(zr.Comment) != ""
}

func extractZipToTempDir(zipPath string) (tmpDir, entryFile string, err error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", "", errors.New("invalid zip archive")
	}
	defer zr.Close()

	type zipMember struct {
		file *zip.File
		rel  string
	}
	var members []zipMember
	for _, f := range zr.File {
		name := strings.TrimPrefix(f.Name, "./")
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		if strings.HasPrefix(name, "__MACOSX/") || path.Base(name) == ".DS_Store" {
			continue
		}
		if strings.Contains(name, "\\") || !filepath.IsLocal(filepath.FromSlash(name)) {
			return "", "", errors.New("unsafe path in zip archive")
		}
		if f.Mode()&os.ModeType != 0 {
			return "", "", errors.New("unsupported special file in zip archive")
		}
		members = append(members, zipMember{file: f, rel: path.Clean(name)})
		if len(members) > maxZipEntries {
			return "", "", fmt.Errorf("zip archive exceeds %d files", maxZipEntries)
		}
	}
	if len(members) == 0 {
		return "", "", errors.New("zip archive contains no regular files")
	}
	md2htmlIdx := -1
	if entry := md2htmlEntry(zr.Comment); entry != "" {
		md2htmlIdx = slices.IndexFunc(members, func(m zipMember) bool { return m.rel == path.Clean(entry) })
	}

	commonRoot := ""
	stripRoot := true
	for i, m := range members {
		top, rest, hasSlash := strings.Cut(m.rel, "/")
		if !hasSlash || rest == "" {
			stripRoot = false
			break
		}
		if i == 0 {
			commonRoot = top
		} else if top != commonRoot {
			stripRoot = false
			break
		}
	}
	if stripRoot && commonRoot != "" {
		prefix := commonRoot + "/"
		for i := range members {
			members[i].rel = strings.TrimPrefix(members[i].rel, prefix)
		}
	}

	tmpDir, err = os.MkdirTemp(tusDir, "unpack-*")
	if err != nil {
		return "", "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	budget := maxUnpackedBytes()
	var total int64
	var rootHTML []string
	var allHTML []string

	for _, m := range members {
		relOS := filepath.FromSlash(m.rel)
		if !filepath.IsLocal(relOS) {
			return "", "", errors.New("unsafe path in zip archive")
		}
		dst := filepath.Join(tmpDir, relOS)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", "", err
		}
		rc, err := m.file.Open()
		if err != nil {
			return "", "", errors.New("corrupt zip entry")
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return "", "", err
		}
		remain := budget - total
		n, copyErr := io.Copy(out, io.LimitReader(rc, remain+1))
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return "", "", errors.New("corrupt zip entry")
		}
		if closeErr != nil {
			return "", "", closeErr
		}
		total += n
		if total > budget {
			return "", "", errors.New("unpacked zip exceeds size limit")
		}

		lower := strings.ToLower(m.rel)
		if strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm") {
			allHTML = append(allHTML, m.rel)
			if !strings.Contains(m.rel, "/") {
				rootHTML = append(rootHTML, m.rel)
			}
		}
	}

	sort.Strings(rootHTML)
	sort.Strings(allHTML)
	if md2htmlIdx >= 0 {
		entryFile = members[md2htmlIdx].rel
	}
	for _, h := range rootHTML {
		if entryFile == "" && strings.EqualFold(h, "index.html") {
			entryFile = h
			break
		}
	}
	if entryFile == "" && len(rootHTML) == 1 {
		entryFile = rootHTML[0]
	}
	if entryFile == "" && len(rootHTML) > 1 {
		entryFile = rootHTML[0]
	}
	if entryFile == "" && len(allHTML) > 0 {
		entryFile = allHTML[0]
	}

	cleanup = false
	return tmpDir, entryFile, nil
}

func swapUnpackedDir(key, newDir string) error {
	target := filepath.Join(dataDir, key+".dir")
	old := filepath.Join(tusDir, "old-"+key+".dir")
	_ = os.RemoveAll(old)
	hasOld := false
	if _, err := os.Stat(target); err == nil {
		if err := os.Rename(target, old); err != nil {
			return err
		}
		hasOld = true
	}
	if newDir != "" {
		if err := os.Rename(newDir, target); err != nil {
			if hasOld {
				_ = os.Rename(old, target)
			}
			return err
		}
	}
	if hasOld {
		_ = os.RemoveAll(old)
	}
	return nil
}

func reqOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") || strings.HasPrefix(baseURL, "https://") {
		scheme = "https"
	}
	if r.Host != "" {
		return scheme + "://" + r.Host
	}
	return baseURL
}

func setShareHeaders(w http.ResponseWriter, r *http.Request, m meta, contentType string) {
	w.Header().Set("ETag", fmt.Sprintf(`"r%d"`, m.rev()))
	w.Header().Set("X-Tmpshare-Rev", strconv.FormatInt(m.rev(), 10))
	w.Header().Set("Link", fmt.Sprintf(`</ch/%s>; rel="tmpshare-channel"`, m.Key))
	if m.visibility() != visibilityPublic || m.PasswordHash != "" {
		w.Header().Set("Cache-Control", "private, no-cache")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}

	mediaType, _, _ := mime.ParseMediaType(contentType)
	if mediaType == "text/html" || mediaType == "image/svg+xml" {
		origin := reqOrigin(r)
		chURL := origin + "/ch/" + m.Key
		chPrefix := chURL + "/"
		sharePrefix := origin + "/" + m.Key + "/"
		csp := fmt.Sprintf(
			"default-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' data: blob:; connect-src %s %s %s; object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action %s",
			chURL, chPrefix, sharePrefix, sharePrefix,
		)
		w.Header().Set("Content-Security-Policy", csp)
	}
}

func serveUnpacked(w http.ResponseWriter, r *http.Request, m meta) {
	prefix := "/" + m.Key
	if r.URL.Path == prefix {
		target := prefix + "/"
		if m.EntryFile != "" && !strings.EqualFold(m.EntryFile, "index.html") {
			target = prefix + "/" + m.EntryFile
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, prefix+"/")
	if sub == "" {
		if m.EntryFile == "" {
			http.NotFound(w, r)
			return
		}
		sub = m.EntryFile
	}
	subOS := filepath.FromSlash(sub)
	if !filepath.IsLocal(subOS) {
		http.NotFound(w, r)
		return
	}
	full := filepath.Join(dataDir, m.Key+".dir", subOS)
	st, err := os.Stat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		internalError(w, err)
		return
	}
	if st.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, r.URL.Path+"/", http.StatusFound)
			return
		}
		full = filepath.Join(full, "index.html")
		st, err = os.Stat(full)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	f, err := os.Open(full)
	if err != nil {
		internalError(w, err)
		return
	}
	defer f.Close()

	ct := detectContentType(filepath.Base(full), "")
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", contentDisposition(dispositionFor(ct), filepath.Base(full)))
	setShareHeaders(w, r, m, ct)
	http.ServeContent(w, r, filepath.Base(full), st.ModTime(), f)
}
