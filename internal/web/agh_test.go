package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mawg/internal/agh"
	"mawg/internal/magitrickle"
	"mawg/internal/platform/fake"
	"mawg/internal/rotator"
	"mawg/internal/store"
)

func TestAghSettingsAndStatus(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fb := fake.New()
	e := rotator.New(st, fb, magitrickle.New("http://127.0.0.1:1"))
	srv := New(st, e, fb, nil, "test", nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/api/v1/agh/settings", "application/json", strings.NewReader(`{"enabled":true,"collectorUrl":"ftp://bad","aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		t.Fatal("invalid URL accepted")
	}
	resp, err = http.Post(ts.URL+"/api/v1/agh/settings", "application/json", strings.NewReader(`{"enabled":true,"collectorUrl":"http://127.0.0.1:8097","aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000","username":"admin","password":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings: %d", resp.StatusCode)
	}
	enabled, url, auth := st.AghSettings()
	if !enabled || url != "http://127.0.0.1:8097" {
		t.Fatalf("stored: %v %s", enabled, url)
	}
	if auth != base64.StdEncoding.EncodeToString([]byte("admin:secret")) {
		t.Fatalf("AGH auth not persisted as Basic credentials")
	}
	resp, err = http.Get(ts.URL + "/api/v1/agh/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", resp.StatusCode)
	}
}

func aghWebStand(t *testing.T) (*httptest.Server, *Server, *store.Store, agh.Paths, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fb := fake.New()
	e := rotator.New(st, fb, magitrickle.New("http://127.0.0.1:1"))
	srv := New(st, e, fb, nil, "test", nil)
	dir := t.TempDir()
	log := filepath.Join(dir, "actions.log")
	initScript := filepath.Join(dir, "init.sh")
	os.WriteFile(initScript, []byte("#!/bin/sh\necho \"$1\" >> "+log+"\n"), 0755)
	p := agh.Paths{Bin: filepath.Join(dir, "agh-for-mawg"), Conf: filepath.Join(dir, "agh-for-mawg.conf"),
		InitScript: initScript, MarkerDir: filepath.Join(dir, "marker")}
	srv.aghPathsOverride = &p
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv, st, p, log
}

func actions(log string) string {
	b, _ := os.ReadFile(log)
	return strings.Join(strings.Fields(string(b)), ",")
}

func putAgh(t *testing.T, ts *httptest.Server, body string) int {
	t.Helper()
	resp, err := http.Post(ts.URL+"/api/v1/agh/settings", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Сохранение настроек перезапускает коллектор только когда изменился его
// конфиг, а переключение галки - не трогает адреса и ручные настройки.
func TestAghSettingsRestartOnlyWhenConfigChanges(t *testing.T) {
	ts, srv, st, p, log := aghWebStand(t)
	os.WriteFile(p.Bin, []byte("bin"), 0755) // коллектор «установлен»
	_ = srv

	base := `"collectorUrl":"http://127.0.0.1:8100","aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000","username":"admin","password":"secret"`
	if code := putAgh(t, ts, `{"enabled":true,`+base+`}`); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	conf, _ := os.ReadFile(p.Conf)
	for _, want := range []string{"AGH_URL='http://192.168.1.2:3000'", "API_PORT=8100"} {
		if !strings.Contains(string(conf), want) {
			t.Fatalf("в конфиге нет %q:\n%s", want, conf)
		}
	}
	if got := actions(log); got != "restart" {
		t.Fatalf("первая запись конфига - рестарт: %q", got)
	}

	// ручная правка интервала, потом сохранение тех же настроек: ни рестарта, ни потери правки
	b, _ := os.ReadFile(p.Conf)
	os.WriteFile(p.Conf, []byte(strings.Replace(string(b), "INTERVAL=45", "INTERVAL=90", 1)), 0600)
	if code := putAgh(t, ts, `{"enabled":true,`+base+`}`); code != 200 {
		t.Fatal(code)
	}
	if got := actions(log); got != "restart" {
		t.Fatalf("те же настройки - без рестарта: %q", got)
	}
	if b, _ = os.ReadFile(p.Conf); !strings.Contains(string(b), "INTERVAL=90") {
		t.Fatal("ручной INTERVAL потерян при сохранении настроек")
	}

	// выключение гасит демон; повторное выключение - нет; включение - старт
	if code := putAgh(t, ts, `{"enabled":false}`); code != 200 {
		t.Fatal(code)
	}
	if got := actions(log); got != "restart,stop" {
		t.Fatalf("выключение: %q", got)
	}
	if _, url, _ := st.AghSettings(); url != "http://127.0.0.1:8100" {
		t.Fatalf("переключение галки затёрло адрес коллектора: %q", url)
	}
	if st.AghSourceURL() != "http://192.168.1.2:3000" {
		t.Fatalf("переключение галки затёрло адрес AGH: %q", st.AghSourceURL())
	}
	if _, _, auth := st.AghSettings(); auth == "" {
		t.Fatal("переключение галки затёрло пароль")
	}
	putAgh(t, ts, `{"enabled":false}`)
	if got := actions(log); got != "restart,stop" {
		t.Fatalf("повторное выключение не должно гасить ещё раз: %q", got)
	}
	putAgh(t, ts, `{"enabled":true}`)
	if got := actions(log); got != "restart,stop,start" {
		t.Fatalf("включение: %q", got)
	}

	// смена адреса AGH - конфиг изменился - рестарт
	putAgh(t, ts, `{"enabled":true,"aghUrl":"http://192.168.1.9:3000"}`)
	if got := actions(log); got != "restart,stop,start,restart" {
		t.Fatalf("смена адреса AGH: %q", got)
	}

	// ручная остановка: включение не должно поднимать демон назад
	st.SetAghManualStop(true)
	putAgh(t, ts, `{"enabled":false}`)
	putAgh(t, ts, `{"enabled":true}`)
	if got := actions(log); strings.HasSuffix(got, ",start") && strings.Count(got, "start") > 1 {
		t.Fatalf("после ручной остановки автостарта быть не должно: %q", got)
	}
}

func TestAghSettingsValidation(t *testing.T) {
	ts, _, st, _, log := aghWebStand(t)
	for name, body := range map[string]string{
		"коллектор не на loopback": `{"enabled":true,"collectorUrl":"http://192.168.1.1:8097","aghUrl":"http://192.168.1.2:3000"}`,
		"коллектор https":          `{"enabled":true,"collectorUrl":"https://127.0.0.1:8097","aghUrl":"http://192.168.1.2:3000"}`,
		"AGH по https":             `{"enabled":true,"aghUrl":"https://192.168.1.2:3000"}`,
		"включить без адреса AGH":  `{"enabled":true}`,
		"пароль без логина":        `{"enabled":false,"aghUrl":"http://192.168.1.2:3000","password":"x"}`,
	} {
		if code := putAgh(t, ts, body); code == 200 {
			t.Errorf("%s: принято", name)
		}
	}
	if enabled, _, _ := st.AghSettings(); enabled || st.AghSourceURL() != "" {
		t.Fatal("отвергнутые настройки не должны сохраняться")
	}
	if actions(log) != "" {
		t.Fatal("отвергнутые настройки не должны трогать службу")
	}
	// адрес заглушка не подставляется
	if st.AghSourceURL() != "" {
		t.Fatalf("угадывать адрес AGH нельзя: %q", st.AghSourceURL())
	}
}

// Область учёта подсетей и частичное обновление: пропущенные поля не меняются
// (раньше запрос без enabled молча выключал интеграцию).
func TestAghSettingsPartialUpdateAndCoverScope(t *testing.T) {
	ts, _, st, _, _ := aghWebStand(t)
	if code := putAgh(t, ts, `{"enabled":true,"aghUrl":"http://192.168.1.2:3000"}`); code != 200 {
		t.Fatal(code)
	}
	if st.AghCoverScope() != "group" {
		t.Fatalf("по умолчанию - группа домена: %q", st.AghCoverScope())
	}
	if code := putAgh(t, ts, `{"coverScope":"all"}`); code != 200 {
		t.Fatalf("coverScope: %d", code)
	}
	if enabled, _, _ := st.AghSettings(); !enabled {
		t.Fatal("запрос без поля enabled не должен выключать интеграцию")
	}
	if st.AghSourceURL() != "http://192.168.1.2:3000" || st.AghCoverScope() != "all" {
		t.Fatalf("настройки: %q %q", st.AghSourceURL(), st.AghCoverScope())
	}
	if out := statusOf(t, ts); out["coverScope"] != "all" {
		t.Fatalf("статус: %v", out["coverScope"])
	}
	if code := putAgh(t, ts, `{"coverScope":"everything"}`); code == 200 {
		t.Fatal("неизвестная область должна отвергаться")
	}
	if st.AghCoverScope() != "all" {
		t.Fatal("отвергнутое значение не должно сохраняться")
	}
	putAgh(t, ts, `{"coverScope":"group"}`)
	if st.AghCoverScope() != "group" {
		t.Fatal("возврат к группе домена")
	}
}

func collectorStub(t *testing.T, apiLevel int, stats string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Write([]byte("ok\n"))
		case "/api/v1/version":
			if apiLevel > 0 {
				fmt.Fprintf(w, `{"name":"agh-for-mawg","version":"abc","api":%d}`, apiLevel)
			} else {
				w.Write([]byte(`{"name":"agh-for-mawg","version":"old"}`))
			}
		case "/api/v1/stats":
			w.Write([]byte(stats))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func statusOf(t *testing.T, ts *httptest.Server) map[string]any {
	t.Helper()
	resp, err := http.Get(ts.URL + "/api/v1/agh/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return out
}

// Статус не ходит в AdGuard Home: соединение берётся из счётчиков коллектора.
func TestAghStatusFromCollectorCounters(t *testing.T) {
	ts, _, st, p, _ := aghWebStand(t)

	// не установлен: никаких ошибок, никакого «демон не отвечает»
	out := statusOf(t, ts)
	if out["installed"] != false || out["lastError"] != nil || out["aghConnection"] != nil {
		t.Fatalf("не установлен: %v", out)
	}

	os.WriteFile(p.Bin, []byte("bin"), 0755)
	cases := []struct {
		name, stats string
		api         int
		conn, errRU string
		outdated    bool
	}{
		{"подключено", `{"poll_ok":5,"poll_attempts":5,"poll_error":""}`, 2, "connected", "", false},
		{"ждём первый опрос", `{"poll_ok":0,"poll_attempts":0,"poll_error":""}`, 2, "pending", "", false},
		{"неверный пароль", `{"poll_ok":0,"poll_attempts":3,"poll_error":"AdGuard Home rejected the login/password (HTTP 401)"}`, 2, "error", "логин/пароль", false},
		{"нет связи", `{"poll_ok":2,"poll_attempts":9,"poll_error":"cannot connect to AdGuard Home: check the address and port"}`, 2, "disconnected", "Не удалось подключиться", false},
		{"старый коллектор без диагностики", `{"poll_ok":1,"poll_attempts":1}`, 0, "connected", "", true},
	}
	for _, c := range cases {
		url := collectorStub(t, c.api, c.stats)
		if err := st.SetAghSettings(true, url, "http://192.168.1.2:3000", ""); err != nil {
			t.Fatal(err)
		}
		out := statusOf(t, ts)
		if out["healthy"] != true || out["aghConnection"] != c.conn {
			t.Errorf("%s: %v", c.name, out)
		}
		if c.errRU != "" && !strings.Contains(fmt.Sprint(out["aghConnectionError"]), c.errRU) {
			t.Errorf("%s: текст ошибки %v", c.name, out["aghConnectionError"])
		}
		if (out["outdated"] == true) != c.outdated {
			t.Errorf("%s: outdated=%v", c.name, out["outdated"])
		}
	}
}

func TestAghCheckEndpoint(t *testing.T) {
	agh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:secret")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"data":[]}`))
	}))
	defer agh.Close()
	ts, _, _, _, _ := aghWebStand(t)
	post := func(body string) (int, map[string]any) {
		resp, err := http.Post(ts.URL+"/api/v1/agh/check", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	// проверка работает до сохранения и до установки коллектора
	if _, out := post(`{"aghUrl":"` + agh.URL + `","username":"admin","password":"secret"}`); out["connection"] != "connected" {
		t.Fatalf("верный пароль: %v", out)
	}
	if _, out := post(`{"aghUrl":"` + agh.URL + `","username":"admin","password":"nope"}`); out["connection"] != "error" || !strings.Contains(fmt.Sprint(out["error"]), "логин/пароль") {
		t.Fatalf("неверный пароль: %v", out)
	}
	if code, _ := post(`{}`); code == 200 {
		t.Fatal("без адреса проверять нечего")
	}
}

func TestProbeAdGuardHomeURL(t *testing.T) {
	t.Run("connected", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/control/querylog" || r.URL.Query().Get("limit") != "1" {
				t.Errorf("unexpected query-log request: %s", r.URL.String())
			}
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))
			if r.Header.Get("Authorization") != want {
				t.Errorf("authorization header mismatch")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()
		state, detail := probeAdGuardHomeURL(context.Background(), ts.URL+"/some/path?ignored=1", base64.StdEncoding.EncodeToString([]byte("admin:secret")))
		if state != "connected" || detail != "" {
			t.Fatalf("got %q, %q", state, detail)
		}
	})
	t.Run("bad credentials", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
		defer ts.Close()
		state, detail := probeAdGuardHomeURL(context.Background(), ts.URL, "")
		if state != "error" || !strings.Contains(detail, "логин/пароль") {
			t.Fatalf("got %q, %q", state, detail)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		addr := ts.URL
		ts.Close()
		state, _ := probeAdGuardHomeURL(context.Background(), addr, "")
		if state != "disconnected" {
			t.Fatalf("got %q", state)
		}
	})
}

// Фильтр доменов демона: по умолчанию включён, переключается частичным запросом.
func TestAghSettingsDomainFilterToggle(t *testing.T) {
	ts, _, st, _, _ := aghWebStand(t)
	if !st.AghDomainFilter() {
		t.Fatal("по умолчанию фильтр доменов включён")
	}
	if out := statusOf(t, ts); out["domainFilter"] != true {
		t.Fatalf("статус: %v", out["domainFilter"])
	}
	if code := putAgh(t, ts, `{"enabled":true,"aghUrl":"http://192.168.1.2:3000"}`); code != 200 {
		t.Fatal(code)
	}
	if code := putAgh(t, ts, `{"domainFilter":false}`); code != 200 {
		t.Fatalf("domainFilter: %d", code)
	}
	if st.AghDomainFilter() {
		t.Fatal("фильтр должен быть выключен")
	}
	if enabled, _, _ := st.AghSettings(); !enabled || st.AghSourceURL() != "http://192.168.1.2:3000" {
		t.Fatal("частичный запрос не должен трогать остальные настройки")
	}
	if out := statusOf(t, ts); out["domainFilter"] != false {
		t.Fatalf("статус: %v", out["domainFilter"])
	}
	putAgh(t, ts, `{"domainFilter":true}`)
	if !st.AghDomainFilter() {
		t.Fatal("включён снова")
	}
}

// Опрос доменов: по умолчанию выключен, сервер проверяется, меняется частичным запросом и
// не трогает остальное.
func TestAghSettingsDomainProbe(t *testing.T) {
	ts, _, st, _, log := aghWebStand(t)
	if on, dns := st.AghProbe(); on || dns != "" {
		t.Fatalf("по умолчанию выключено: %v %q", on, dns)
	}
	if code := putAgh(t, ts, `{"enabled":true,"aghUrl":"http://192.168.1.2:3000"}`); code != 200 {
		t.Fatal(code)
	}
	out := statusOf(t, ts)
	if out["probe"] != false || out["probeServer"] != "192.168.1.2:53" {
		t.Fatalf("статус: %v %v", out["probe"], out["probeServer"])
	}
	if code := putAgh(t, ts, `{"probe":true}`); code != 200 {
		t.Fatal(code)
	}
	if code := putAgh(t, ts, `{"probeDns":"10.0.0.1"}`); code != 200 {
		t.Fatal(code)
	}
	if on, dns := st.AghProbe(); !on || dns != "10.0.0.1:53" {
		t.Fatalf("сохранено: %v %q", on, dns)
	}
	if enabled, _, _ := st.AghSettings(); !enabled || st.AghSourceURL() != "http://192.168.1.2:3000" {
		t.Fatal("частичный запрос не должен трогать остальное")
	}
	if code := putAgh(t, ts, `{"probeDns":"http://bad:53"}`); code == 200 {
		t.Fatal("некорректный сервер принят")
	}
	if _, dns := st.AghProbe(); dns != "10.0.0.1:53" {
		t.Fatalf("отвергнутое не сохраняется: %q", dns)
	}
	if code := putAgh(t, ts, `{"probeDns":""}`); code != 200 {
		t.Fatal(code)
	}
	if out := statusOf(t, ts); out["probeDns"] != "" || out["probeServer"] != "192.168.1.2:53" {
		t.Fatalf("авто-сервер: %v %v", out["probeDns"], out["probeServer"])
	}
	if actions(log) != "" {
		t.Fatalf("настройки опроса не трогают службу коллектора: %q", actions(log))
	}
}
