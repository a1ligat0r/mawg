package web

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mawg/internal/magitrickle"
	"mawg/internal/platform/fake"
	"mawg/internal/rotator"
	"mawg/internal/store"
)

func TestAghSettingsAndStatus(t *testing.T) {
	st, err := store.Open(t.TempDir()); if err != nil { t.Fatal(err) }
	fb := fake.New()
	e := rotator.New(st, fb, magitrickle.New("http://127.0.0.1:1"))
	srv := New(st, e, fb, nil, "test", nil)
	ts := httptest.NewServer(srv.Handler()); defer ts.Close()
	resp, err := http.Post(ts.URL+"/api/v1/agh/settings", "application/json", strings.NewReader(`{"enabled":true,"collectorUrl":"ftp://bad","aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000"}`))
	if err != nil { t.Fatal(err) }; if resp.StatusCode == http.StatusOK { t.Fatal("invalid URL accepted") }
	resp, err = http.Post(ts.URL+"/api/v1/agh/settings", "application/json", strings.NewReader(`{"enabled":true,"collectorUrl":"http://127.0.0.1:8097","aghUrl":"http://192.168.1.2:3000/control/querylog?limit=1000","username":"admin","password":"secret"}`))
	if err != nil { t.Fatal(err) }; if resp.StatusCode != http.StatusOK { t.Fatalf("settings: %d",resp.StatusCode) }
	enabled, url, auth := st.AghSettings(); if !enabled || url != "http://127.0.0.1:8097" { t.Fatalf("stored: %v %s",enabled,url) }
 if auth != base64.StdEncoding.EncodeToString([]byte("admin:secret")) { t.Fatalf("AGH auth not persisted as Basic credentials") }
	resp, err = http.Get(ts.URL+"/api/v1/agh/status"); if err != nil { t.Fatal(err) }; defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK { t.Fatalf("status: %d",resp.StatusCode) }
}

func TestCheckAghConnection(t *testing.T) {
 t.Run("connected", func(t *testing.T) {
  ts:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request) {
   if r.URL.Path!="/control/status" { t.Errorf("unexpected path: %s",r.URL.Path) }
   if r.Header.Get("Authorization")!="Basic "+base64.StdEncoding.EncodeToString([]byte("admin:secret")) { t.Errorf("missing basic auth") }
   w.WriteHeader(http.StatusOK)
  }))
  defer ts.Close()
  got:=checkAghConnection(ts.URL,base64.StdEncoding.EncodeToString([]byte("admin:secret")))
  if got.State!="connected" { t.Fatalf("got %+v",got) }
 })
 t.Run("bad credentials", func(t *testing.T) {
  ts:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(http.StatusUnauthorized)}))
  defer ts.Close()
  got:=checkAghConnection(ts.URL,"")
  if got.State!="auth_error" { t.Fatalf("got %+v",got) }
 })
 t.Run("unreachable", func(t *testing.T) {
  ts:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){}))
  addr:=ts.URL
  ts.Close()
  got:=checkAghConnection(addr,"")
  if got.State!="unreachable" { t.Fatalf("got %+v",got) }
 })
}
