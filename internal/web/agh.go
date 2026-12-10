package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"mawg/internal/sniq"
)

func (s *Server) getAghStatus(w http.ResponseWriter, r *http.Request) {
	enabled, url, _ := s.store.AghSettings()
	client := sniq.New(url, "")
	out := map[string]any{"enabled": enabled, "url": url}
	out["healthy"] = client.Healthz(r.Context())
	if out["healthy"] == true {
		if version, err := client.Version(r.Context()); err == nil { out["version"] = version }
		if stats, err := client.Stats(r.Context()); err == nil { out["stats"] = stats }
	}
	if s.engine != nil {
		st := s.engine.AghStatus()
		out["learned"] = map[string]any{"groups": st.Groups, "total": st.Total}
		out["lastError"], out["lastOk"] = st.LastError, st.LastOK
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putAghSettings(w http.ResponseWriter, r *http.Request) {
	var req struct { Enabled bool `json:"enabled"`; URL string `json:"url"` }
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil { writeErr(w, fmt.Errorf("кривой запрос")); return }
	if req.URL == "" { req.URL = "http://127.0.0.1:8097" }
	if err := s.store.SetAghSettings(req.Enabled, req.URL, ""); err != nil { writeErr(w, err); return }
	msg := "выключен"; if req.Enabled { msg = "включён" }
	s.store.LogEvent("agh", "settings", "сбор DNS-ответов AGH "+msg)
	// Следующий 45-секундный тик применит новый endpoint.
	_, url, _ := s.store.AghSettings()
	writeJSON(w, http.StatusOK, map[string]any{"enabled": req.Enabled, "url": url})
}

func waitAghHealth(c *sniq.Client, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.Healthz(context.Background()) { return true }
		time.Sleep(300*time.Millisecond)
	}
	return false
}
