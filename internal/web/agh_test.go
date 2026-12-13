package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mawg/internal/magitrickle"
	"mawg/internal/platform/fake"
	"mawg/internal/rotator"
	"mawg/internal/store"
)

func aghTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fb := fake.New()
	e := rotator.New(st, fb, magitrickle.New("http://127.0.0.1:1"))
	srv := New(st, e, fb, nil, "test", nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st
}

func post(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAghSettingsAndStatus(t *testing.T) {
	ts, st := aghTestServer(t)

	if code, _ := post(t, ts.URL+"/api/v1/agh/settings", `{"enabled":true,"aghUrl":"ftp://bad"}`); code == http.StatusOK {
		t.Fatal("некорректный адрес принят")
	}
	if code, _ := post(t, ts.URL+"/api/v1/agh/settings", `{"enabled":true,"aghUrl":""}`); code == http.StatusOK {
		t.Fatal("включить без адреса нельзя")
	}
	code, out := post(t, ts.URL+"/api/v1/agh/settings",
		`{"enabled":true,"aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000","username":"admin","password":"secret"}`)
	if code != http.StatusOK {
		t.Fatalf("settings: %d %v", code, out)
	}
	enabled, url, auth := st.AghSettings()
	if !enabled || url != "http://192.168.1.2:3000" {
		t.Fatalf("сохранено: %v %s", enabled, url)
	}
	if auth != base64.StdEncoding.EncodeToString([]byte("admin:secret")) {
		t.Fatal("учётные данные должны сохраняться как Basic")
	}

	// переключение галки без адреса и пароля не затирает ни то, ни другое
	if code, _ := post(t, ts.URL+"/api/v1/agh/settings", `{"enabled":false}`); code != http.StatusOK {
		t.Fatalf("toggle: %d", code)
	}
	enabled, url, auth2 := st.AghSettings()
	if enabled || url != "http://192.168.1.2:3000" || auth2 != auth {
		t.Fatalf("toggle затёр настройки: %v %q", enabled, url)
	}

	resp, err := http.Get(ts.URL + "/api/v1/agh/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var status map[string]any
	json.NewDecoder(resp.Body).Decode(&status)
	if resp.StatusCode != http.StatusOK || status["authConfigured"] != true || status["authUsername"] != "admin" || status["url"] != "http://192.168.1.2:3000" {
		t.Fatalf("status: %d %v", resp.StatusCode, status)
	}
	if _, leaked := status["authToken"]; leaked || strings.Contains(resp.Header.Get("Content-Type")+toStr(status), "secret") {
		t.Fatal("пароль не должен попадать в статус")
	}

	// пустой пароль очищает учётные данные
	post(t, ts.URL+"/api/v1/agh/settings", `{"enabled":false,"password":""}`)
	if _, _, a := st.AghSettings(); a != "" {
		t.Fatal("пустой пароль должен очищать данные")
	}
}

func toStr(m map[string]any) string { b, _ := json.Marshal(m); return string(b) }

func TestAghCheckEndpoint(t *testing.T) {
	agh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:secret")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte(`{"data":[]}`))
	}))
	defer agh.Close()
	ts, _ := aghTestServer(t)

	// проверка до сохранения: адрес и пароль из запроса
	_, out := post(t, ts.URL+"/api/v1/agh/check", `{"aghUrl":"`+agh.URL+`","username":"admin","password":"secret"}`)
	if out["connection"] != "connected" {
		t.Fatalf("верный пароль: %v", out)
	}
	_, out = post(t, ts.URL+"/api/v1/agh/check", `{"aghUrl":"`+agh.URL+`","username":"admin","password":"nope"}`)
	if out["connection"] != "error" || !strings.Contains(out["error"].(string), "логин/пароль") {
		t.Fatalf("неверный пароль: %v", out)
	}
	if code, _ := post(t, ts.URL+"/api/v1/agh/check", `{}`); code == http.StatusOK {
		t.Fatal("без адреса проверять нечего")
	}
}

func TestProbeAdGuardHomeURL(t *testing.T) {
	t.Run("connected, путь и query из адреса отбрасываются", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/control/querylog" || r.URL.Query().Get("limit") != "1" {
				t.Errorf("неожиданный запрос: %s", r.URL.String())
			}
			if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:secret")) {
				t.Errorf("заголовок авторизации")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()
		state, detail := probeAdGuardHomeURL(context.Background(), ts.URL+"/control/querylog?limit=1000", base64.StdEncoding.EncodeToString([]byte("admin:secret")))
		if state != "connected" || detail != "" {
			t.Fatalf("got %q, %q", state, detail)
		}
	})
	t.Run("префикс пути за обратным прокси сохраняется", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/adguard/control/querylog" {
				t.Errorf("путь: %s", r.URL.Path)
			}
		}))
		defer ts.Close()
		if state, _ := probeAdGuardHomeURL(context.Background(), ts.URL+"/adguard/", ""); state != "connected" {
			t.Fatalf("got %q", state)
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
		if state, _ := probeAdGuardHomeURL(context.Background(), addr, ""); state != "disconnected" {
			t.Fatalf("got %q", state)
		}
	})
}
