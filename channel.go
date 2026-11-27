package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxChannelSlots   = 16
	maxSlotBytes      = 1 << 20
	defaultWaitWindow = 50 * time.Second
	sseKeepaliveTick  = 25 * time.Second
)

type channelEvent struct {
	Event string
	Data  string
}

type channelBroker struct {
	mu      sync.Mutex
	keySubs map[string]map[chan channelEvent]struct{}
	allSubs map[chan channelEvent]struct{}
}

var hub = &channelBroker{
	keySubs: map[string]map[chan channelEvent]struct{}{},
	allSubs: map[chan channelEvent]struct{}{},
}

func (b *channelBroker) subscribeKey(key string) (chan channelEvent, func()) {
	ch := make(chan channelEvent, 16)
	b.mu.Lock()
	set := b.keySubs[key]
	if set == nil {
		set = map[chan channelEvent]struct{}{}
		b.keySubs[key] = set
	}
	set[ch] = struct{}{}
	b.mu.Unlock()

	return ch, func() {
		b.mu.Lock()
		if s := b.keySubs[key]; s != nil {
			delete(s, ch)
			if len(s) == 0 {
				delete(b.keySubs, key)
			}
		}
		b.mu.Unlock()
	}
}

func (b *channelBroker) subscribeAll() (chan channelEvent, func()) {
	ch := make(chan channelEvent, 16)
	b.mu.Lock()
	b.allSubs[ch] = struct{}{}
	b.mu.Unlock()

	return ch, func() {
		b.mu.Lock()
		delete(b.allSubs, ch)
		b.mu.Unlock()
	}
}

func (b *channelBroker) publish(key, event string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	msg := channelEvent{Event: event, Data: string(raw)}
	b.mu.Lock()
	for ch := range b.keySubs[key] {
		select {
		case ch <- msg:
		default:
		}
	}
	for ch := range b.allSubs {
		select {
		case ch <- msg:
		default:
		}
	}
	b.mu.Unlock()
}

type slotSummary struct {
	Size        int64     `json:"size"`
	ContentType string    `json:"content_type"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func validSlotName(name string) bool {
	if len(name) == 0 || len(name) > 64 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".ct") {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return !strings.Contains(name, "..")
}

func channelDir(key string) string {
	return filepath.Join(dataDir, key+".ch")
}

func readChannelSlotsUnlocked(key string) map[string]slotSummary {
	out := map[string]slotSummary{}
	entries, err := os.ReadDir(channelDir(key))
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !validSlotName(name) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		ct := ""
		if b, err := os.ReadFile(filepath.Join(channelDir(key), name+".ct")); err == nil {
			ct = strings.TrimSpace(string(b))
		}
		out[name] = slotSummary{
			Size:        info.Size(),
			ContentType: detectContentType(name, ct),
			UpdatedAt:   info.ModTime().UTC(),
		}
	}
	return out
}

func channelStatePayload(m meta, slots map[string]slotSummary) map[string]any {
	return map[string]any{
		"key":        m.Key,
		"name":       m.Name,
		"rev":        m.rev(),
		"updated_at": m.updatedAt(),
		"expires_at": m.ExpiresAt,
		"channel":    m.channelMode(),
		"data_rev":   m.DataRev,
		"data":       slots,
	}
}

func authorizeChannelRead(w http.ResponseWriter, r *http.Request, key string) (meta, identity, bool, bool) {
	m, err := readMeta(key)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			http.NotFound(w, r)
			return meta{}, identity{}, false, false
		}
		internalError(w, err)
		return meta{}, identity{}, false, false
	}
	if time.Now().After(m.ExpiresAt) {
		_ = purge(key)
		http.NotFound(w, r)
		return meta{}, identity{}, false, false
	}
	who, authenticated := authenticate(r)
	if !canRead(who, authenticated, m) {
		if !authenticated && oidcLogin != nil && wantsHTML(r) {
			http.Redirect(w, r, "/oidc/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return meta{}, identity{}, false, false
		}
		http.NotFound(w, r)
		return meta{}, identity{}, false, false
	}
	if !hasPasswordAccess(r, who, authenticated, m) {
		http.Error(w, "password required", http.StatusUnauthorized)
		return meta{}, identity{}, false, false
	}
	return m, who, authenticated, true
}

func channelHandler(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/ch/")
	key, tail, hasSub := strings.Cut(rest, "/")
	if !validKey(key) {
		http.NotFound(w, r)
		return
	}
	m, who, authenticated, ok := authorizeChannelRead(w, r, key)
	if !ok {
		return
	}

	if !hasSub || tail == "" {
		serveChannelState(w, r, m)
		return
	}
	if tail == "events" {
		serveChannelEvents(w, r, m)
		return
	}
	if slot, ok := strings.CutPrefix(tail, "data/"); ok && validSlotName(slot) {
		serveChannelSlot(w, r, m, who, authenticated, slot)
		return
	}
	http.NotFound(w, r)
}

func parseWaitTimeout(raw string) time.Duration {
	if raw == "" {
		return defaultWaitWindow
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return defaultWaitWindow
	}
	return min(d, defaultWaitWindow)
}

func serveChannelState(w http.ResponseWriter, r *http.Request, initial meta) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	rawWaitRev := q.Get("wait")
	rawWaitData := q.Get("wait_data")

	var (
		hasWaitRev  bool
		waitRev     int64
		hasWaitData bool
		waitData    int64
	)
	if rawWaitRev != "" {
		v, err := strconv.ParseInt(rawWaitRev, 10, 64)
		if err != nil || v < 0 {
			http.Error(w, "invalid wait parameter", http.StatusBadRequest)
			return
		}
		hasWaitRev, waitRev = true, v
	}
	if rawWaitData != "" {
		v, err := strconv.ParseInt(rawWaitData, 10, 64)
		if err != nil || v < 0 {
			http.Error(w, "invalid wait_data parameter", http.StatusBadRequest)
			return
		}
		hasWaitData, waitData = true, v
	}

	m := initial
	if hasWaitRev || hasWaitData {
		ch, unsub := hub.subscribeKey(m.Key)
		defer unsub()

		var err error
		m, err = readMeta(m.Key)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		ready := func(cur meta) bool {
			return (hasWaitRev && cur.rev() > waitRev) || (hasWaitData && cur.DataRev > waitData)
		}
		if !ready(m) {
			timer := time.NewTimer(parseWaitTimeout(q.Get("timeout")))
			defer timer.Stop()
		loop:
			for {
				select {
				case <-r.Context().Done():
					return
				case <-timer.C:
					break loop
				case ev := <-ch:
					if ev.Event == "deleted" {
						http.NotFound(w, r)
						return
					}
					cur, rerr := readMeta(m.Key)
					if rerr != nil {
						http.NotFound(w, r)
						return
					}
					m = cur
					if ready(m) {
						break loop
					}
				}
			}
		}
	}

	mu.Lock()
	slots := readChannelSlotsUnlocked(m.Key)
	mu.Unlock()

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, channelStatePayload(m, slots))
}

func serveChannelEvents(w http.ResponseWriter, r *http.Request, m meta) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, unsub := hub.subscribeKey(m.Key)
	defer unsub()

	cur, err := readMeta(m.Key)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	mu.Lock()
	slots := readChannelSlotsUnlocked(cur.Key)
	mu.Unlock()
	initRaw, _ := json.Marshal(channelStatePayload(cur, slots))

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	_, _ = fmt.Fprintf(w, "event: state\ndata: %s\n\n", initRaw)
	flusher.Flush()

	ticker := time.NewTicker(sseKeepaliveTick)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = io.WriteString(w, ": keepalive\n\n")
			flusher.Flush()
		case ev := <-ch:
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Event, ev.Data)
			flusher.Flush()
			if ev.Event == "deleted" {
				return
			}
		}
	}
}

func dashboardEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, unsub := hub.subscribeAll()
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	_, _ = io.WriteString(w, "event: connected\ndata: {}\n\n")
	flusher.Flush()

	ticker := time.NewTicker(sseKeepaliveTick)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = io.WriteString(w, ": keepalive\n\n")
			flusher.Flush()
		case ev := <-ch:
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Event, ev.Data)
			flusher.Flush()
		}
	}
}

func serveChannelSlot(w http.ResponseWriter, r *http.Request, m meta, who identity, authenticated bool, slot string) {
	dir := channelDir(m.Key)
	slotPath := filepath.Join(dir, slot)

	switch r.Method {
	case http.MethodGet, http.MethodHead:
		f, err := os.Open(slotPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				http.NotFound(w, r)
				return
			}
			internalError(w, err)
			return
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			internalError(w, err)
			return
		}
		ct := ""
		if b, err := os.ReadFile(slotPath + ".ct"); err == nil {
			ct = strings.TrimSpace(string(b))
		}
		w.Header().Set("Content-Type", detectContentType(slot, ct))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("ETag", fmt.Sprintf(`"d%d"`, m.DataRev))
		http.ServeContent(w, r, slot, st.ModTime(), f)

	case http.MethodPut, http.MethodPost:
		if !canManage(who, authenticated, m) && m.channelMode() != channelReadWrite {
			http.Error(w, "channel is read-only", http.StatusForbidden)
			return
		}
		body := http.MaxBytesReader(w, r.Body, maxSlotBytes)
		defer body.Close()

		if err := os.MkdirAll(dir, 0o755); err != nil {
			internalError(w, err)
			return
		}
		tmp, err := os.CreateTemp(tusDir, "slot-*")
		if err != nil {
			internalError(w, err)
			return
		}
		tmpPath := tmp.Name()
		n, copyErr := io.Copy(tmp, body)
		closeErr := tmp.Close()
		if copyErr != nil {
			_ = os.Remove(tmpPath)
			uploadError(w, copyErr)
			return
		}
		if closeErr != nil {
			_ = os.Remove(tmpPath)
			internalError(w, closeErr)
			return
		}

		ct := detectContentType(slot, r.Header.Get("Content-Type"))

		mu.Lock()
		cur, err := readMetaUnlocked(m.Key)
		if err != nil {
			mu.Unlock()
			_ = os.Remove(tmpPath)
			http.NotFound(w, r)
			return
		}
		slots := readChannelSlotsUnlocked(m.Key)
		if _, exists := slots[slot]; !exists && len(slots) >= maxChannelSlots {
			mu.Unlock()
			_ = os.Remove(tmpPath)
			http.Error(w, "too many channel slots", http.StatusConflict)
			return
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			mu.Unlock()
			_ = os.Remove(tmpPath)
			internalError(w, err)
			return
		}
		if err := os.Rename(tmpPath, slotPath); err != nil {
			mu.Unlock()
			_ = os.Remove(tmpPath)
			internalError(w, err)
			return
		}
		_ = os.WriteFile(slotPath+".ct", []byte(ct), 0o644)
		cur.DataRev++
		if err := writeMeta(m.Key, cur); err != nil {
			mu.Unlock()
			internalError(w, err)
			return
		}
		dataRev := cur.DataRev
		mu.Unlock()

		payload := map[string]any{
			"key":      m.Key,
			"slot":     slot,
			"size":     n,
			"data_rev": dataRev,
		}
		hub.publish(m.Key, "data", payload)
		writeJSON(w, http.StatusOK, payload)

	case http.MethodDelete:
		if !canManage(who, authenticated, m) && m.channelMode() != channelReadWrite {
			http.Error(w, "channel is read-only", http.StatusForbidden)
			return
		}
		mu.Lock()
		cur, err := readMetaUnlocked(m.Key)
		if err != nil {
			mu.Unlock()
			http.NotFound(w, r)
			return
		}
		if err := os.Remove(slotPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			mu.Unlock()
			internalError(w, err)
			return
		}
		_ = os.Remove(slotPath + ".ct")
		cur.DataRev++
		if err := writeMeta(m.Key, cur); err != nil {
			mu.Unlock()
			internalError(w, err)
			return
		}
		dataRev := cur.DataRev
		mu.Unlock()

		payload := map[string]any{
			"key":      m.Key,
			"slot":     slot,
			"deleted":  true,
			"data_rev": dataRev,
		}
		hub.publish(m.Key, "data", payload)
		writeJSON(w, http.StatusOK, payload)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
