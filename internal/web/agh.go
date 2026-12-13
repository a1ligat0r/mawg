package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"mawg/internal/agh"
)

// Источник AdGuard Home встроен в mawg (internal/agh + rotator): здесь только
// настройки, статус и явная проверка соединения. Статус не ходит в AGH сам -
// состояние опроса берётся у поллера.

// aghAuthUsername достаёт логин из сохранённых base64("логин:пароль").
func aghAuthUsername(auth string) string {
	raw, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(string(raw), ':'); i >= 0 {
		return string(raw[:i])
	}
	return ""
}

// probeAdGuardHomeURL - один запрос к журналу AGH ровно тем же путём, что и
// поллер. Результат: connected | disconnected (не достучались) | error
// (достучались, но не годится).
func probeAdGuardHomeURL(ctx context.Context, rawURL, auth string) (string, string) {
	base, err := agh.NormalizeURL(rawURL)
	if err != nil {
		return "error", "Некорректный адрес AdGuard Home"
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, base+"/control/querylog?limit=1", nil)
	if err != nil {
		return "error", "Не удалось сформировать запрос к AdGuard Home"
	}
	if auth != "" {
		if _, derr := base64.StdEncoding.DecodeString(auth); derr != nil {
			return "error", "Не удалось прочитать сохранённые данные авторизации"
		}
		req.Header.Set("Authorization", "Basic "+auth)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return "disconnected", "Не удалось связаться с AdGuard Home: " + err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	switch resp.StatusCode {
	case http.StatusOK:
		return "connected", ""
	case http.StatusUnauthorized, http.StatusForbidden:
		return "error", fmt.Sprintf("Неверные логин/пароль AdGuard Home (HTTP %d)", resp.StatusCode)
	default:
		return "error", fmt.Sprintf("AdGuard Home ответил HTTP %d", resp.StatusCode)
	}
}

// aghCreds: пароль nil - оставить сохранённые данные, "" - очистить, иначе
// собрать base64(логин:пароль); пустой логин берётся из сохранённых.
func aghCreds(oldAuth, username string, password *string) (string, error) {
	if password == nil {
		return oldAuth, nil
	}
	if *password == "" {
		return "", nil
	}
	user := username
	if user == "" {
		user = aghAuthUsername(oldAuth)
	}
	if user == "" {
		return "", fmt.Errorf("укажите логин AdGuard Home")
	}
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + *password)), nil
}

func (s *Server) getAghStatus(w http.ResponseWriter, r *http.Request) {
	enabled, url, auth := s.store.AghSettings()
	out := map[string]any{
		"enabled":        enabled,
		"url":            url,
		"authConfigured": auth != "",
		"authUsername":   aghAuthUsername(auth),
	}
	if s.engine != nil {
		st := s.engine.AghStatus()
		out["healthy"] = st.Healthy
		out["learned"] = map[string]any{"groups": st.Groups, "total": st.Total}
		if st.LastError != "" {
			out["lastError"] = st.LastError
		}
		if st.LastOK != "" {
			out["lastOk"] = st.LastOK
		}
		if st.Stats != nil {
			out["stats"] = st.Stats
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putAghSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled  bool    `json:"enabled"`
		AGHURL   string  `json:"aghUrl"`
		Username string  `json:"username"`
		Password *string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, fmt.Errorf("кривой запрос"))
		return
	}
	_, oldURL, oldAuth := s.store.AghSettings()
	auth, err := aghCreds(oldAuth, req.Username, req.Password)
	if err != nil {
		writeErr(w, err)
		return
	}
	// пустой адрес в запросе = «не менять»: переключение галки не должно
	// затирать введённый адрес
	url := strings.TrimSpace(req.AGHURL)
	if url == "" {
		url = oldURL
	}
	if err := s.store.SetAghSettings(req.Enabled, url, auth); err != nil {
		writeErr(w, err)
		return
	}
	if s.engine != nil {
		s.engine.AghKick()
	}
	msg := "выключен"
	if req.Enabled {
		msg = "включён"
	}
	s.store.LogEvent("agh", "settings", "сбор DNS-ответов AGH "+msg)
	_, stored, _ := s.store.AghSettings()
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled, "url": stored, "authConfigured": auth != ""})
}

// postAghCheck - явная проверка соединения с AGH. Пустые поля берутся из
// сохранённых настроек, так что адрес и пароль можно проверить до сохранения.
func (s *Server) postAghCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AGHURL   string  `json:"aghUrl"`
		Username string  `json:"username"`
		Password *string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	_, url, oldAuth := s.store.AghSettings()
	if u := strings.TrimSpace(req.AGHURL); u != "" {
		url = u
	}
	if url == "" {
		writeErr(w, fmt.Errorf("укажите адрес AdGuard Home"))
		return
	}
	auth, err := aghCreds(oldAuth, req.Username, req.Password)
	if err != nil {
		writeErr(w, err)
		return
	}
	state, detail := probeAdGuardHomeURL(r.Context(), url, auth)
	out := map[string]any{"connection": state}
	if detail != "" {
		out["error"] = detail
	}
	writeJSON(w, http.StatusOK, out)
}
