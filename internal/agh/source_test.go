package agh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockAnswer struct{ Type, Value string }

type mockEntry struct {
	Name, Type, Reason string
	At                 time.Time
	Answers            []mockAnswer
}

// mockAGH - /control/querylog как у AdGuard Home: новые записи первыми,
// limit и older_than (строго старше), поле oldest.
type mockAGH struct {
	mu      sync.Mutex
	entries []mockEntry
	reqs    int
	auth    string // ожидаемый Authorization, пусто - без проверки
	status  int    // не 0 - отвечаем этим кодом
	body    string // не пусто - отдаём как есть
}

func (m *mockAGH) add(e ...mockEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, e...)
}

func (m *mockAGH) requests() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reqs
}

func (m *mockAGH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reqs++
	if r.URL.Path != "/control/querylog" {
		http.NotFound(w, r)
		return
	}
	if m.auth != "" && r.Header.Get("Authorization") != m.auth {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if m.status != 0 {
		w.WriteHeader(m.status)
		return
	}
	if m.body != "" {
		w.Write([]byte(m.body))
		return
	}
	limit := 500
	fmt.Sscan(r.URL.Query().Get("limit"), &limit)
	var older time.Time
	if v := r.URL.Query().Get("older_than"); v != "" {
		older, _ = time.Parse(time.RFC3339Nano, v)
	}
	// новые первыми
	idx := make([]int, len(m.entries))
	for i := range idx {
		idx[i] = i
	}
	for i := 0; i < len(idx); i++ {
		for j := i + 1; j < len(idx); j++ {
			if m.entries[idx[j]].At.After(m.entries[idx[i]].At) {
				idx[i], idx[j] = idx[j], idx[i]
			}
		}
	}
	var data []map[string]any
	oldest := ""
	for _, i := range idx {
		e := m.entries[i]
		if !older.IsZero() && !e.At.Before(older) {
			continue
		}
		if len(data) == limit {
			break
		}
		typ := e.Type
		if typ == "" {
			typ = "A"
		}
		ans := []map[string]any{}
		for _, a := range e.Answers {
			ans = append(ans, map[string]any{"type": a.Type, "value": a.Value, "ttl": 300})
		}
		reason := e.Reason
		if reason == "" {
			reason = "NotFilteredNotFound"
		}
		oldest = e.At.UTC().Format(time.RFC3339Nano)
		data = append(data, map[string]any{
			"answer": ans, "client": "192.168.1.50", "elapsedMs": "1.2", "reason": reason,
			"question": map[string]any{"class": "IN", "name": e.Name, "type": typ},
			"time":     e.At.UTC().Format(time.RFC3339Nano), "status": "NOERROR", "upstream": "https://dns.test",
		})
	}
	json.NewEncoder(w).Encode(map[string]any{"data": data, "oldest": oldest})
}

func a(name, ip string, at time.Time) mockEntry {
	return mockEntry{Name: name, At: at, Answers: []mockAnswer{{"A", ip}}}
}

func newTestSource(t *testing.T, m *mockAGH, auth string) (*Source, *time.Time) {
	t.Helper()
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	s, err := New(srv.URL, auth)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	return s, &now
}

func snapMap(s *Source) map[string]int64 {
	out := map[string]int64{}
	for _, e := range s.Snapshot() {
		out[e.Name+" "+e.CIDR] = e.LastSeen
	}
	return out
}

// Регрессия C-демона: метка времени записи - время из журнала, а не время
// опроса. Запись трёхдневной давности не должна ни попасть в таблицу, ни
// получить свежую метку.
func TestPollUsesLogTimestamps(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	recent := now.Add(-90 * time.Second).Truncate(time.Second)
	m.add(
		a("Site.Example.org.", "93.184.216.10", recent),
		a("old.example.net", "198.51.100.1", now.Add(-72*time.Hour)),
	)
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := snapMap(s)
	if len(got) != 1 {
		t.Fatalf("таблица: %v", got)
	}
	if ts, ok := got["site.example.org 93.184.216.10/32"]; !ok || ts != recent.Unix() {
		t.Fatalf("имя нормализуется, last_seen = время из журнала (%d): %v", recent.Unix(), got)
	}
	if st := s.Stats(); st.SkippedStale != 1 || st.PollOK != 1 {
		t.Fatalf("stats: %+v", st)
	}
}

func TestPollFilters(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	at := now.Add(-time.Minute)
	m.add(
		a("ok.example.com", "93.184.216.34", at),
		mockEntry{Name: "ads.example.com", At: at, Reason: "FilteredBlackList", Answers: []mockAnswer{{"A", "93.184.216.35"}}},
		mockEntry{Name: "safe.example.com", At: at, Reason: "FilteredSafeSearch", Answers: []mockAnswer{{"A", "93.184.216.36"}}},
		mockEntry{Name: "nas.home.arpa", At: at, Reason: "Rewrite", Answers: []mockAnswer{{"A", "93.184.216.37"}}},
		a("zero.example.com", "0.0.0.0", at),
		a("lo.example.com", "127.0.0.1", at),
		a("lan.example.com", "192.168.1.10", at),
		a("ll.example.com", "169.254.1.1", at),
		a("mc.example.com", "224.0.0.1", at),
		a("bad.example.com", "not-an-ip", at),
		mockEntry{Name: "v6.example.com", Type: "AAAA", At: at, Answers: []mockAnswer{{"AAAA", "2001:db8::1"}}},
		mockEntry{Name: "mixed.example.com", At: at, Answers: []mockAnswer{
			{"CNAME", "cdn.example.com."}, {"A", "151.101.1.1"}, {"A", "151.101.65.1"},
		}},
		mockEntry{Name: "cnameonly.example.com", At: at, Answers: []mockAnswer{{"CNAME", "x.example.com."}}},
	)
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := snapMap(s)
	for _, want := range []string{"ok.example.com 93.184.216.34/32", "mixed.example.com 151.101.1.1/32", "mixed.example.com 151.101.65.1/32"} {
		if _, ok := got[want]; !ok {
			t.Errorf("нет %q в %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("лишнее в таблице: %v", got)
	}
	st := s.Stats()
	if st.SkippedBlocked != 3 || st.SkippedReserved != 5 {
		t.Errorf("stats: %+v", st)
	}
}

// Пик трафика между опросами не теряется: опрос идёт назад по страницам до
// курсора, а не читает только свежую страницу.
func TestPollPaginatesUntilCursor(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	base := now.Add(-6 * time.Hour)
	for i := 0; i < 2500; i++ {
		m.add(a(fmt.Sprintf("h%d.example.com", i), fmt.Sprintf("20.%d.%d.1", i/250, i%250), base.Add(time.Duration(i)*time.Second)))
	}
	ctx := context.Background()
	if err := s.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Snapshot()); n != 2500 {
		t.Fatalf("первичная догрузка: %d из 2500", n)
	}

	// между опросами пришло 1500 новых записей - больше одной страницы
	before := m.requests()
	start := base.Add(2501 * time.Second)
	for i := 0; i < 1500; i++ {
		m.add(a(fmt.Sprintf("burst%d.example.com", i), fmt.Sprintf("30.%d.%d.1", i/250, i%250), start.Add(time.Duration(i)*time.Millisecond*10)))
	}
	if err := s.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Snapshot()); n != 4000 {
		t.Fatalf("после пика: %d, ждали 4000 (ничего не потеряно)", n)
	}
	if used := m.requests() - before; used != 2 {
		t.Fatalf("пик в 1500 записей: ждали 2 страницы, запросов %d", used)
	}

	// тишина - ровно один запрос
	before = m.requests()
	if err := s.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if used := m.requests() - before; used != 1 {
		t.Fatalf("без новых записей запросов должно быть 1, а %d", used)
	}
}

// Переполнение вытесняет самые давние пары, а не отбрасывает свежие
// (в C-демоне новая пара пропадала, пока таблица не истечёт целиком).
func TestCapacityEvictsOldestNotNewest(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	s.capacity = 100
	for i := 0; i < 150; i++ {
		m.add(a(fmt.Sprintf("n%03d.example.com", i), fmt.Sprintf("40.0.0.%d", i+1), now.Add(-time.Duration(150-i)*time.Minute+time.Hour*0)))
	}
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := snapMap(s)
	if len(got) != 100 {
		t.Fatalf("размер %d", len(got))
	}
	if _, ok := got["n149.example.com 40.0.0.150/32"]; !ok {
		t.Fatal("самая свежая пара вытеснена")
	}
	if _, ok := got["n000.example.com 40.0.0.1/32"]; ok {
		t.Fatal("самая давняя пара должна была уйти")
	}
	if s.Stats().Evicted != 50 {
		t.Fatalf("evicted: %d", s.Stats().Evicted)
	}
}

func TestTTLExpiresOnLaterPoll(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	m.add(a("x.example.com", "50.0.0.1", now.Add(-time.Hour)))
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.Snapshot()) != 1 {
		t.Fatal("пара должна быть")
	}
	*now = now.Add(25 * time.Hour) // сутки без запросов этого имени
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Snapshot()); n != 0 {
		t.Fatalf("пара должна истечь по времени из журнала, осталось %d", n)
	}
}

func TestSnapshotOrderIsDeterministic(t *testing.T) {
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	at := now.Add(-time.Minute).Truncate(time.Second)
	m.add(a("b.example.com", "60.0.0.2", at), a("a.example.com", "60.0.0.1", at), a("c.example.com", "60.0.0.3", at.Add(-time.Hour)))
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range s.Snapshot() {
		names = append(names, e.Name)
	}
	if strings.Join(names, ",") != "c.example.com,a.example.com,b.example.com" {
		t.Fatalf("порядок: %v", names)
	}
}

func TestAuthHeaderAndErrors(t *testing.T) {
	auth := base64.StdEncoding.EncodeToString([]byte("admin:secret"))
	m := &mockAGH{auth: "Basic " + auth}
	s, now := newTestSource(t, m, auth)
	m.add(a("x.example.com", "70.0.0.1", now.Add(-time.Minute)))
	if err := s.Poll(context.Background()); err != nil {
		t.Fatalf("с верным паролем: %v", err)
	}

	srv := httptest.NewServer(m)
	defer srv.Close()
	wrong, _ := New(srv.URL, base64.StdEncoding.EncodeToString([]byte("admin:wrong")))
	if err := wrong.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "логин/пароль") {
		t.Fatalf("401 должен давать понятную ошибку: %v", err)
	}
	if wrong.Stats().LastError == "" || wrong.Stats().PollOK != 0 {
		t.Fatalf("stats: %+v", wrong.Stats())
	}

	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"http 500", 500, "", "HTTP 500"},
		{"не журнал", 0, `{"hello":"world"}`, "нет поля data"},
		{"не json", 0, `<html>login</html>`, "не похож на журнал"},
		{"data не массив", 0, `{"data":{"a":1}}`, "не массив"},
	}
	for _, c := range cases {
		mm := &mockAGH{status: c.status, body: c.body}
		ss, _ := newTestSource(t, mm, "")
		err := ss.Poll(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (ждали %q)", c.name, err, c.want)
		}
	}

	dead := httptest.NewServer(http.NotFoundHandler())
	addr := dead.URL
	dead.Close()
	ds, _ := New(addr, "")
	if err := ds.Poll(context.Background()); err == nil || !strings.Contains(err.Error(), "не удалось связаться") {
		t.Fatalf("недоступный адрес: %v", err)
	}
}

// Пустой журнал - не ошибка ("data": null и "data": []); сбой опроса не
// стирает накопленную таблицу.
func TestEmptyLogAndFailureKeepsTable(t *testing.T) {
	for _, body := range []string{`{"data":null,"oldest":""}`, `{"data":[],"oldest":""}`} {
		m := &mockAGH{body: body}
		s, _ := newTestSource(t, m, "")
		if err := s.Poll(context.Background()); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
	}
	m := &mockAGH{}
	s, now := newTestSource(t, m, "")
	m.add(a("x.example.com", "80.0.0.1", now.Add(-time.Minute)))
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.status = 500
	m.mu.Unlock()
	if err := s.Poll(context.Background()); err == nil {
		t.Fatal("ждали ошибку")
	}
	if len(s.Snapshot()) != 1 {
		t.Fatal("сбой опроса не должен стирать таблицу")
	}
}

// Одна странная запись (значение ответа не строка, время не то) не ломает
// опрос целиком.
func TestOddEntriesDoNotBreakPoll(t *testing.T) {
	now := time.Now().UTC()
	good := now.Add(-time.Minute).Format(time.RFC3339Nano)
	m := &mockAGH{body: fmt.Sprintf(`{"oldest":"","data":[
		{"time":%q,"question":{"name":"weird.example.com","type":"HTTPS"},"answer":[{"type":"HTTPS","value":{"priority":1}}]},
		{"time":"вчера","question":{"name":"badtime.example.com","type":"A"},"answer":[{"type":"A","value":"90.0.0.1"}]},
		{"time":%q,"question":{"name":"ok.example.com","type":"A"},"answer":[{"type":"A","value":{"x":1}},{"type":"A","value":"90.0.0.2"}]},
		{"time":%q,"question":"oops","answer":null}
	]}`, good, good, good)}
	s, _ := newTestSource(t, m, "")
	if err := s.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := snapMap(s)
	if len(got) != 1 {
		t.Fatalf("таблица: %v", got)
	}
	if _, ok := got["ok.example.com 90.0.0.2/32"]; !ok {
		t.Fatalf("нет ok.example.com: %v", got)
	}
	if s.Stats().BadEntries < 2 {
		t.Fatalf("плохие записи не посчитаны: %+v", s.Stats())
	}
}

func TestNormalizeURL(t *testing.T) {
	ok := map[string]string{
		"http://192.168.1.2:3000":                             "http://192.168.1.2:3000",
		"http://192.168.1.2:3000/":                            "http://192.168.1.2:3000",
		"http://192.168.1.2:3000/control/querylog?limit=1000": "http://192.168.1.2:3000",
		" https://adguard.lan/ ":                              "https://adguard.lan",
		"https://router.lan/adguard/control/querylog":         "https://router.lan/adguard",
		"https://router.lan/adguard/":                         "https://router.lan/adguard",
	}
	for in, want := range ok {
		got, err := NormalizeURL(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v (ждали %q)", in, got, err, want)
		}
	}
	for _, in := range []string{"", "192.168.1.2:3000", "ftp://x", "http://", "http://user:pass@host"} {
		if _, err := NormalizeURL(in); err == nil {
			t.Errorf("%q должен отвергаться", in)
		}
	}
	if _, err := New("http://x", "не-base64"); err == nil {
		t.Error("битый auth должен отвергаться")
	}
}

func TestRoutable(t *testing.T) {
	no := []string{"0.0.0.0", "0.1.2.3", "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.9.9", "224.0.0.251", "239.1.1.1", "240.0.0.1", "255.255.255.255", "::1", "2001:db8::1"}
	yes := []string{"1.1.1.1", "93.184.216.34", "151.101.1.1", "100.64.0.1", "8.8.8.8"}
	for _, s := range no {
		if Routable(netip.MustParseAddr(s)) {
			t.Errorf("%s не должен быть routable", s)
		}
	}
	for _, s := range yes {
		if !Routable(netip.MustParseAddr(s)) {
			t.Errorf("%s должен быть routable", s)
		}
	}
	if !Routable(netip.MustParseAddr("::ffff:93.184.216.34")) {
		t.Error("IPv4-mapped должен разворачиваться")
	}
}
