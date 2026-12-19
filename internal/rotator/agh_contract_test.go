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
	"mawg/internal/magitrickle"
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
	// other.net не совпадает ни с одним правилом группы: демон с фильтром его уже не хранит
	if d, _ := agh.FetchStats(ctx, collector); d.Table.Addresses != 2 {
		t.Fatalf("таблица демона: %+v", d.Table)
	}
}

func atomic32(p *int32) int32 { return atomic.LoadInt32(p) }

// startRealDaemon запускает настоящий agh-for-mawg против мока AdGuard Home и ждёт первого опроса.
func startRealDaemon(t *testing.T, bin, aghURL string) string {
	t.Helper()
	port := freePort(t)
	cmd := exec.Command(bin, "-u", aghURL, "-s", filepath.Join(t.TempDir(), "state.db"), "-p", fmt.Sprint(port), "-i", "30")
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
		}
	})
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(8 * time.Second)
	for {
		if st, err := agh.FetchStats(context.Background(), base); err == nil && st.PollOK >= 1 {
			return base
		}
		if time.Now().After(deadline) {
			t.Fatal("демон не сделал первый опрос")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Фильтр доменов с настоящим демоном: шум не попадает в таблицу, новое правило добирает
// пары нового имени из журнала сразу (демон перечитывает окно), regex возвращает «принимать всё».
func TestContractDomainFilterWithRealDaemon(t *testing.T) {
	bin := os.Getenv("AGH_FOR_MAWG_BIN")
	if bin == "" {
		t.Skip("AGH_FOR_MAWG_BIN не задан")
	}
	now := time.Now()
	rows := []map[string]any{
		qrow("a.example.com", "A", "", now.Add(-time.Minute), "93.184.216.34"),
		qrow("b.other.org", "A", "", now.Add(-2*time.Minute), "151.101.1.1"),
	}
	for i := 0; i < 150; i++ { // шум: реклама, CDN, трекеры сети
		rows = append(rows, qrow(fmt.Sprintf("noise%d.cdn.tracker-net.io", i), "A", "", now.Add(-time.Duration(i+1)*time.Second), fmt.Sprintf("61.%d.%d.7", i/250, i%250)))
	}
	ag := &contractAGH{rows: rows}
	agSrv := httptest.NewServer(ag)
	defer agSrv.Close()
	collector := startRealDaemon(t, bin, agSrv.URL)
	ctx := context.Background()

	_, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, collector, mtURL)
	// без фильтра демон хранит всё: 2 + 150 пар
	if st, _ := agh.FetchStats(ctx, collector); st.DomainFilter.Mode != "all" || st.Table.Addresses != 152 {
		t.Fatalf("до фильтра: %+v", st)
	}
	w.tick(ctx)
	desired := agh.BuildDomainFilter((*state)[0].Rules)
	st, err := agh.FetchStats(ctx, collector)
	if err != nil {
		t.Fatal(err)
	}
	if st.DomainFilter.Mode != "list" || st.DomainFilter.Patterns != 1 || st.DomainFilter.Rev != desired.Rev() {
		t.Fatalf("демон принял фильтр: %+v (ждали rev %s)", st.DomainFilter, desired.Rev())
	}
	if st.Table.Addresses != 1 || st.Table.Names != 1 {
		t.Fatalf("шум вычищен, остался a.example.com: %+v", st.Table)
	}
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "93.184.216.34/32" {
		t.Fatalf("в группе: %v", got)
	}

	// новое правило группы: пары other.org никогда не хранились - демон должен добрать их из журнала
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "n9", Type: "namespace", Rule: "other.org", Enable: true})
	w.tick(ctx) // отправляет новый фильтр
	deadline := time.Now().Add(6 * time.Second)
	for {
		if st, _ := agh.FetchStats(ctx, collector); st != nil && st.Table.Addresses == 2 {
			break
		}
		if time.Now().After(deadline) {
			st, _ := agh.FetchStats(ctx, collector)
			t.Fatalf("демон не добрал пары нового имени из журнала за 6 с: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(ctx)
	got := aghManagedRules((*state)[0])
	if len(got) != 2 {
		t.Fatalf("оба домена в группе: %v", got)
	}

	// regex: фильтр не выразить - демон снова принимает всё и перечитывает окно
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "rx", Type: "regex", Rule: `^noise\d+\.`, Enable: true})
	w.tick(ctx)
	deadline = time.Now().Add(6 * time.Second)
	for {
		if st, _ := agh.FetchStats(ctx, collector); st != nil && st.DomainFilter.Mode == "all" && st.Table.Addresses == 152 {
			break
		}
		if time.Now().After(deadline) {
			st, _ := agh.FetchStats(ctx, collector)
			t.Fatalf("после regex демон должен принимать всё: %+v", st)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
