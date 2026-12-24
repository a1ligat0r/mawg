package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mawg/internal/agh"
	"mawg/internal/sniq"
)

func (s *Server) aghPaths() agh.Paths {
	if s.aghPathsOverride != nil {
		return *s.aghPathsOverride
	}
	return agh.PathsFor(s.backend.Name())
}
func (s *Server) aghClient() *sniq.Client {
	_, url, _ := s.store.AghSettings()
	return sniq.New(url, "")
}
func aghMarkerVersion(p agh.Paths) string { return agh.ReadMarker(p).Version }
func (s *Server) waitAghHealth(timeout time.Duration) bool {
	c := s.aghClient()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if c.Healthz(context.Background()) {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

func (s *Server) aghPort() int {
	_, u, _ := s.store.AghSettings()
	port, _ := agh.PortFromCollectorURL(u)
	return port
}

func probeAdGuardHomeURL(ctx context.Context, rawURL, auth string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "error", "Некорректный адрес AdGuard Home"
	}
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "/control/querylog", "", "limit=1", ""
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "error", "Не удалось сформировать запрос к AdGuard Home"
	}
	if auth != "" {
		raw, decodeErr := base64.StdEncoding.DecodeString(auth)
		if decodeErr != nil {
			return "error", "Не удалось прочитать сохранённые данные авторизации"
		}
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(raw))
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
		return "error", "Неверные логин/пароль AdGuard Home (HTTP " + fmt.Sprint(resp.StatusCode) + ")"
	default:
		return "error", "AdGuard Home ответил HTTP " + fmt.Sprint(resp.StatusCode)
	}
}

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

// getAghStatus не ходит в AdGuard Home сам: состояние опроса берётся из
// счётчиков коллектора (он и есть тот, кто ходит). Явная проверка соединения -
// POST /agh/check.
func (s *Server) getAghStatus(w http.ResponseWriter, r *http.Request) {
	p := s.aghPaths()
	enabled, collectorURL, auth := s.store.AghSettings()
	out := map[string]any{
		"installed": agh.Installed(p), "managed": agh.ManagedByMawg(p), "enabled": enabled,
		"url": collectorURL, "aghUrl": s.store.AghSourceURL(), "authConfigured": auth != "",
		"authUsername": aghAuthUsername(auth), "arch": aghAssetArch(), "coverScope": s.store.AghCoverScope(),
		"domainFilter": s.store.AghDomainFilter(),
	}
	probeOn, probeDNS := s.store.AghProbe()
	out["probe"], out["probeDns"] = probeOn, probeDNS
	if probeDNS != "" {
		out["probeServer"] = probeDNS
	} else if d := agh.DefaultDNSServer(s.store.AghSourceURL()); d != "" {
		out["probeServer"] = d
	}
	c := s.aghClient()
	healthy := agh.Installed(p) && c.Healthz(r.Context())
	out["healthy"] = healthy
	version := aghMarkerVersion(p)
	if healthy {
		if ct, e := agh.FetchContract(r.Context(), collectorURL); e == nil {
			if ct.Version != "" {
				version = ct.Version
			}
			out["apiLevel"] = ct.API
			// старый коллектор работает, но без диагностики опроса и счётчиков пропусков
			out["outdated"] = ct.API < agh.ContractAPI
		}
		if st, e := agh.FetchStats(r.Context(), collectorURL); e == nil {
			out["stats"] = st
			switch {
			case st.PollError != "":
				state := "error"
				if strings.Contains(st.PollError, "cannot connect") || strings.Contains(st.PollError, "did not answer") {
					state = "disconnected"
				}
				out["aghConnection"] = state
				out["aghConnectionError"] = agh.PollErrorRU(st.PollError)
			case st.PollOK > 0:
				out["aghConnection"] = "connected"
			default:
				out["aghConnection"] = "pending"
			}
		}
	}
	out["version"] = version
	if agh.Installed(p) {
		out["running"] = healthy
	}
	if s.engine != nil {
		st := s.engine.AghStatus()
		out["learned"] = map[string]any{"groups": st.Groups, "total": st.Total}
		out["manuallyStopped"] = st.ManuallyStopped
		if st.Probe != nil {
			out["probeStats"] = st.Probe
		}
		if st.FilterMode != "" {
			out["filter"] = map[string]any{"mode": st.FilterMode, "patterns": st.FilterPatterns, "reason": st.FilterReason}
		}
		if st.LastError != "" && agh.Installed(p) && enabled {
			out["lastError"] = st.LastError
		}
		if st.LastOK != "" {
			out["lastOk"] = st.LastOK
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func aghAssetArch() string {
	a, _, e := agh.DetectArch()
	if e != nil {
		return ""
	}
	return agh.AssetArch(a)
}
func (s *Server) getAghReleases(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	rel, e := agh.LatestReleaseFn(ctx)
	if e != nil {
		writeErr(w, e)
		return
	}
	arch, detail, e := agh.DetectArch()
	if e != nil {
		writeErr(w, e)
		return
	}
	asset, ok := rel.Asset(arch)
	out := map[string]any{"tag": rel.Tag, "arch": arch, "archDetail": detail, "asset": nil, "current": aghMarkerVersion(s.aghPaths())}
	if ok {
		out["asset"] = asset
		out["updateAvailable"] = agh.UpdateAvailable(s.aghPaths(), asset)
	}
	writeJSON(w, http.StatusOK, out)
}
func (s *Server) putAghSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		// Enabled и CoverScope необязательны: пропущенное поле не меняется
		Enabled      *bool   `json:"enabled"`
		CollectorURL string  `json:"collectorUrl"`
		AGHURL       string  `json:"aghUrl"`
		Username     string  `json:"username"`
		Password     *string `json:"password"`
		CoverScope   *string `json:"coverScope"`
		DomainFilter *bool   `json:"domainFilter"`
		Probe        *bool   `json:"probe"`
		ProbeDNS     *string `json:"probeDns"`
	}
	if e := json.NewDecoder(r.Body).Decode(&req); e != nil {
		writeErr(w, fmt.Errorf("кривой запрос"))
		return
	}
	oldEnabled, oldCollector, oldAuth := s.store.AghSettings()
	enabled := oldEnabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.CoverScope != nil {
		if e := s.store.SetAghCoverScope(*req.CoverScope); e != nil {
			writeErr(w, e)
			return
		}
	}
	if req.Probe != nil || req.ProbeDNS != nil {
		on, dns := s.store.AghProbe()
		if req.Probe != nil {
			on = *req.Probe
		}
		if req.ProbeDNS != nil {
			dns = *req.ProbeDNS
		}
		if e := s.store.SetAghProbe(on, dns); e != nil {
			writeErr(w, e)
			return
		}
		if s.engine != nil {
			s.engine.AghKick()
		}
	}
	if req.DomainFilter != nil {
		if e := s.store.SetAghDomainFilter(*req.DomainFilter); e != nil {
			writeErr(w, e)
			return
		}
		if s.engine != nil {
			s.engine.AghKick() // отправить демону новый фильтр не дожидаясь тика
		}
	}
	oldSource := s.store.AghSourceURL()
	auth, e := aghCreds(oldAuth, req.Username, req.Password)
	if e != nil {
		writeErr(w, e)
		return
	}
	// пустое поле в запросе = «не менять»: переключение галки не должно
	// затирать введённые адреса
	collector := strings.TrimSpace(req.CollectorURL)
	if collector == "" {
		collector = oldCollector
	}
	source := strings.TrimSpace(req.AGHURL)
	if source == "" {
		source = oldSource
	}
	if e := s.store.SetAghSettings(enabled, collector, source, auth); e != nil {
		writeErr(w, e)
		return
	}
	collector = strings.TrimRight(collector, "/")
	source = s.store.AghSourceURL()
	p := s.aghPaths()
	if agh.Installed(p) {
		port, _ := agh.PortFromCollectorURL(collector) // уже проверен хранилищем
		changed, e := agh.WriteConfig(p, agh.Config{SourceURL: source, Auth: auth, Port: port})
		if e != nil {
			writeErr(w, fmt.Errorf("настройки сохранены в MAWG, но конфиг коллектора не записан: %w", e))
			return
		}
		manual := s.engine != nil && s.engine.AghManuallyStopped()
		var action string
		switch {
		case enabled && !manual && changed:
			action = "restart" // демон читает конфиг только при старте
		case enabled && !manual && !oldEnabled:
			action = "start"
		case !enabled && oldEnabled:
			action = "stop" // выключено значит не работает; ручной остановкой не считается
		}
		if action != "" {
			if e := agh.Service(p, action, nil); e != nil {
				writeErr(w, fmt.Errorf("настройки сохранены, но действие %q над коллектором не удалось: %w", action, e))
				return
			}
		}
	}
	if enabled != oldEnabled {
		msg := "выключен"
		if enabled {
			msg = "включён"
		}
		s.store.LogEvent("agh", "settings", "сбор DNS-ответов AGH "+msg)
	}
	_, _, newAuth := s.store.AghSettings()
	probeOn, probeDNS := s.store.AghProbe()
	writeJSON(w, http.StatusOK, map[string]any{"enabled": enabled, "url": collector, "aghUrl": source, "authConfigured": newAuth != "", "coverScope": s.store.AghCoverScope(), "domainFilter": s.store.AghDomainFilter(), "probe": probeOn, "probeDns": probeDNS})
}

// postAghCheck - явная проверка соединения с AGH. Пустые поля берутся из
// сохранённых настроек, так что адрес и пароль можно проверить до сохранения
// и до установки коллектора.
func (s *Server) postAghCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AGHURL   string  `json:"aghUrl"`
		Username string  `json:"username"`
		Password *string `json:"password"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	_, _, oldAuth := s.store.AghSettings()
	url := strings.TrimSpace(req.AGHURL)
	if url == "" {
		url = s.store.AghSourceURL()
	}
	if url == "" {
		writeErr(w, fmt.Errorf("укажите адрес AdGuard Home"))
		return
	}
	auth, e := aghCreds(oldAuth, req.Username, req.Password)
	if e != nil {
		writeErr(w, e)
		return
	}
	state, detail := probeAdGuardHomeURL(r.Context(), url, auth)
	out := map[string]any{"connection": state}
	if detail != "" {
		out["error"] = detail
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) postAghInstall(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 290*time.Second)
	defer cancel()
	rel, e := agh.LatestReleaseFn(ctx)
	if e != nil {
		writeErr(w, e)
		return
	}
	arch, _, e := agh.DetectArch()
	if e != nil {
		writeErr(w, e)
		return
	}
	asset, ok := rel.Asset(arch)
	if !ok {
		writeErr(w, fmt.Errorf("в релизе %s нет архива для архитектуры %s", rel.Tag, arch))
		return
	}
	_, _, auth := s.store.AghSettings()
	sourceURL := s.store.AghSourceURL()
	res, e := agh.Install(ctx, agh.InstallOptions{Paths: s.aghPaths(), Asset: asset, AghURL: sourceURL, AghAuth: auth, Port: s.aghPort()})
	if e != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": e.Error(), "output": res.Log})
		return
	}
	if !s.waitAghHealth(15 * time.Second) {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "коллектор не поднялся за 15 секунд; проверьте системный журнал и конфиг"})
		return
	}
	s.sysCache.reset()
	s.store.LogEvent("agh", "install", "установлен "+res.Version+" ("+asset.Name+")")
	writeJSON(w, 200, map[string]any{"ok": true, "version": res.Version, "output": res.Log})
}
func (s *Server) postAghUpload(w http.ResponseWriter, r *http.Request) {
	if e := r.ParseMultipartForm(64 << 20); e != nil {
		writeErr(w, fmt.Errorf("архив не принят: %v", e))
		return
	}
	f, h, e := r.FormFile("file")
	if e != nil {
		writeErr(w, fmt.Errorf("файл не найден"))
		return
	}
	defer f.Close()
	data, e := io.ReadAll(io.LimitReader(f, 64<<20))
	if e != nil {
		writeErr(w, e)
		return
	}
	_, _, auth := s.store.AghSettings()
	sourceURL := s.store.AghSourceURL()
	res, e := agh.Install(r.Context(), agh.InstallOptions{Paths: s.aghPaths(), Asset: agh.ReleaseAsset{Name: h.Filename}, Archive: data, AghURL: sourceURL, AghAuth: auth, Port: s.aghPort()})
	if e != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": e.Error(), "output": res.Log})
		return
	}
	if !s.waitAghHealth(15 * time.Second) {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "коллектор не поднялся за 15 секунд"})
		return
	}
	s.sysCache.reset()
	s.store.LogEvent("agh", "install", "установлен из архива "+h.Filename+" ("+res.Version+")")
	writeJSON(w, 200, map[string]any{"ok": true, "version": res.Version, "output": res.Log})
}
func (s *Server) postAghPower(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if e := json.NewDecoder(r.Body).Decode(&req); e != nil || req.Action == "" {
		writeErr(w, fmt.Errorf("нужно действие start|stop|restart|uninstall"))
		return
	}
	p := s.aghPaths()
	if !agh.Installed(p) && req.Action != "uninstall" {
		writeErr(w, fmt.Errorf("коллектор AGH не установлен"))
		return
	}
	switch req.Action {
	case "start", "restart":
		if e := agh.Service(p, req.Action, nil); e != nil {
			writeErr(w, e)
			return
		}
		if !s.waitAghHealth(15 * time.Second) {
			writeErr(w, fmt.Errorf("коллектор не поднялся за 15 секунд"))
			return
		}
		if s.engine != nil {
			s.engine.AghManualStart()
		}
	case "stop":
		if s.engine != nil {
			s.engine.AghManualStop()
		}
		if e := agh.Service(p, "stop", nil); e != nil {
			if s.engine != nil {
				s.engine.AghManualStart()
			}
			writeErr(w, e)
			return
		}
	case "uninstall":
		if e := agh.Uninstall(p, nil); e != nil {
			writeErr(w, e)
			return
		}
		if s.engine != nil {
			s.engine.AghTeardown()
		}
	default:
		writeErr(w, fmt.Errorf("неизвестное действие %q", req.Action))
		return
	}
	s.sysCache.reset()
	s.store.LogEvent("agh", "power", "действие "+req.Action)
	writeJSON(w, 200, map[string]any{"ok": true})
}
