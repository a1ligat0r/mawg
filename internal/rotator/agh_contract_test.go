package rotator

// Контракт «настоящий демон agh-for-mawg <-> mawg»: реальный бинарь против мока
// AdGuard Home, поллер mawg против демона, мок MagiTrickle. Нужен собранный
// демон: AGH_FOR_MAWG_BIN=/путь/к/agh-for-mawg go test ./internal/rotator -run Contract
// (без переменной тест пропускается; в CI модуля он гоняется на каждой сборке).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"mawg/internal/agh"
)

type contractAGH struct {
	mu   sync.Mutex
	rows []map[string]any
}

func (m *contractAGH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/control/querylog" {
		http.NotFound(w, r)
		return
	}
	m.mu.Lock()
	rows := append([]map[string]any(nil), m.rows...)
	m.mu.Unlock()
	json.NewEncoder(w).Encode(map[string]any{"data": rows, "oldest": ""})
}

func qrow(name, typ, reason string, ts time.Time, ips ...string) map[string]any {
	var ans []map[string]any
	for _, ip := range ips {
		ans = append(ans, map[string]any{"type": "A", "value": ip, "ttl": 60})
	}
	if reason == "" {
		reason = "NotFilteredNotFound"
	}
	return map[string]any{
		"time": ts.UTC().Format(time.RFC3339Nano), "reason": reason, "answer": ans,
		"question": map[string]any{"name": name, "type": typ, "class": "IN"},
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestContractRealDaemonWithMawgWorker(t *testing.T) {
	bin := os.Getenv("AGH_FOR_MAWG_BIN")
	if bin == "" {
		t.Skip("AGH_FOR_MAWG_BIN не задан")
	}
	now := time.Now()
	ag := &contractAGH{rows: []map[string]any{
		qrow("a.example.com", "A", "", now.Add(-time.Minute), "93.184.216.34"),
		qrow("b.example.com", "A", "", now.Add(-2*time.Minute), "151.101.1.1", "151.101.65.1"),
		qrow("ads.example.com", "A", "FilteredBlackList", now.Add(-time.Minute), "0.0.0.0"), // блокировка AGH
		qrow("nas.example.com", "A", "Rewrite", now.Add(-time.Minute), "192.168.1.10"),
		qrow("lan.example.com", "A", "", now.Add(-time.Minute), "10.1.2.3"),
		qrow("old.example.com", "A", "", now.Add(-72*time.Hour), "198.51.100.9"),
		qrow("v6.example.com", "AAAA", "", now.Add(-time.Minute)),
		qrow("other.net", "A", "", now.Add(-time.Minute), "5.6.7.8"), // не матчится правилами группы
	}}
	agSrv := httptest.NewServer(ag)
	defer agSrv.Close()

	port := freePort(t)
	dir := t.TempDir()
	cmd := exec.Command(bin, "-u", agSrv.URL, "-s", filepath.Join(dir, "state.db"), "-p", fmt.Sprint(port), "-i", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			t.Error("демон не завершился по SIGTERM за 5 с")
		}
	})
	collector := fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(8 * time.Second)
	ctx := context.Background()
	for {
		if st, err := agh.FetchStats(ctx, collector); err == nil && st.PollOK >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("демон не сделал первый опрос")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// разбор настоящих ответов демона клиентом mawg
	ct, err := agh.FetchContract(ctx, collector)
	if err != nil || ct.API < agh.ContractAPI || ct.Name != "agh-for-mawg" {
		t.Fatalf("контракт: %+v %v (mawg ждёт api>=%d)", ct, err, agh.ContractAPI)
	}
	st, err := agh.FetchStats(ctx, collector)
	if err != nil {
		t.Fatal(err)
	}
	if st.SkippedBlocked != 2 || st.SkippedReserved != 1 || st.SkippedStale != 1 || st.PollError != "" || st.Table.Addresses != 4 {
		t.Fatalf("счётчики демона: %+v", st)
	}

	// поллер mawg против настоящего демона
	_, mtURL, state, puts := aghStands(t)
	w, store := newTestAghWorker(t, collector, mtURL)
	if err := store.SetAghSettings(true, collector, "http://127.0.0.1:3000", ""); err != nil {
		t.Fatal(err)
	}
	// старый фильтр подсетей, залитый прежним mawg: должен быть снят
	old := "93.184.216.0/24\n"
	req, _ := http.NewRequest(http.MethodPut, collector+"/api/v1/exclude-subnets", strings.NewReader(old))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		t.Fatalf("PUT старого фильтра: %v", err)
	}
	if d, _ := agh.FetchStats(ctx, collector); d.Table.Addresses != 3 {
		t.Fatalf("старый фильтр должен был вычистить 93.184.216.34: %+v", d.Table)
	}

	w.tick(ctx) // снимает старый фильтр; вычищенный им адрес вернётся лишь с новым DNS-запросом
	got := aghManagedRules((*state)[0])
	want := map[string]bool{"151.101.1.1/32": true, "151.101.65.1/32": true}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] {
		t.Fatalf("в группе: %v, ждали адреса b.example.com (a.example.com вычищен старым фильтром, который снят)", got)
	}
	if n := atomic32(puts); n != 1 {
		t.Fatalf("PUT в MT: %d", n)
	}
	// блокировки, LAN-адреса, устаревшее и AAAA не доехали ни до группы, ни до выученного
	for _, bad := range []string{"0.0.0.0/32", "192.168.1.10/32", "10.1.2.3/32", "198.51.100.9/32"} {
		for _, g := range got {
			if g == bad {
				t.Fatalf("попал нежелательный адрес %s", bad)
			}
		}
	}
	if s := w.status(); !s.Healthy || s.Total != 2 {
		t.Fatalf("статус: %+v", s)
	}
	// ещё тики: без изменений в DNS ни одной лишней записи в MT
	for i := 0; i < 3; i++ {
		w.tick(ctx)
	}
	if n := atomic32(puts); n != 1 {
		t.Fatalf("лишние записи в MT на ровном месте: %d", n)
	}
	// фильтр у демона действительно пуст
	if d, _ := agh.FetchStats(ctx, collector); d.Table.Addresses != 3 {
		t.Fatalf("таблица демона: %+v", d.Table)
	}
}

func atomic32(p *int32) int32 { return atomic.LoadInt32(p) }
