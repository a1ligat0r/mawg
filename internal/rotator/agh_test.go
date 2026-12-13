package rotator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mawg/internal/cascade"
	"mawg/internal/magitrickle"
	"mawg/internal/store"
)

type aghRow struct {
	name, ip string
	at       time.Time
}

// aghLog - журнал AdGuard Home: новые записи первыми, limit/older_than.
type aghLog struct {
	mu   sync.Mutex
	rows []aghRow
	fail atomic.Bool
}

func (l *aghLog) set(rows ...aghRow) {
	l.mu.Lock()
	l.rows = rows
	l.mu.Unlock()
}

func (l *aghLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/control/querylog" {
		http.NotFound(w, r)
		return
	}
	if l.fail.Load() {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var older time.Time
	if v := r.URL.Query().Get("older_than"); v != "" {
		older, _ = time.Parse(time.RFC3339Nano, v)
	}
	l.mu.Lock()
	rows := append([]aghRow(nil), l.rows...)
	l.mu.Unlock()
	for i := 0; i < len(rows); i++ { // новые первыми
		for j := i + 1; j < len(rows); j++ {
			if rows[j].at.After(rows[i].at) {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}
	var data []map[string]any
	for _, row := range rows {
		if !older.IsZero() && !row.at.Before(older) {
			continue
		}
		if len(data) == 1000 {
			break
		}
		data = append(data, map[string]any{
			"time": row.at.UTC().Format(time.RFC3339Nano), "reason": "NotFilteredNotFound",
			"question": map[string]any{"name": row.name, "type": "A", "class": "IN"},
			"answer":   []map[string]any{{"type": "A", "value": row.ip, "ttl": 60}},
		})
	}
	json.NewEncoder(w).Encode(map[string]any{"data": data, "oldest": ""})
}

func newAghLog(t *testing.T, rows ...aghRow) (*aghLog, string) {
	t.Helper()
	l := &aghLog{}
	l.set(rows...)
	srv := httptest.NewServer(l)
	t.Cleanup(srv.Close)
	return l, srv.URL
}

// MT с одной доменной группой example.com
func mtStand(t *testing.T) (mtURL string, mtState *[]magitrickle.Group, puts *int32) {
	t.Helper()
	magitrickle.SetShadowStorage(nil, nil)
	state := &[]magitrickle.Group{{
		ID: "g1", Name: "сервис", Interface: "wg0", Enable: true,
		Rules: []magitrickle.Rule{
			{ID: "r1", Type: "namespace", Rule: "example.com", Enable: true},
			{ID: "r2", Type: "regex", Rule: `zz(?=x)`, Enable: true}, // вне stdlib - Skipped
		},
	}}
	var putCount int32
	mt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/groups":
			json.NewEncoder(w).Encode(map[string]any{"groups": *state})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/groups":
			var req struct {
				Groups []magitrickle.Group `json:"groups"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			for i := range req.Groups {
				if req.Groups[i].ID == "" {
					req.Groups[i].ID = "mock" + strconv.Itoa(i)
				}
			}
			*state = req.Groups
			atomic.AddInt32(&putCount, 1)
			w.WriteHeader(200)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(mt.Close)
	return mt.URL, state, &putCount
}

func newTestAghWorker(t *testing.T, aghURL, mtURL string) (*aghWorker, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(true, aghURL, ""); err != nil {
		t.Fatal(err)
	}
	mtClient := magitrickle.New(mtURL)
	casc := cascade.New(st, mtClient)
	return newAghWorker(st, mtClient, casc), st
}

func aghManagedRules(g magitrickle.Group) []string {
	var out []string
	for _, r := range g.Rules {
		if r.Name == "agh" && r.Type == "subnet" {
			out = append(out, r.Rule)
		}
	}
	return out
}

func eventsOf(st *store.Store, kind string) (n int) {
	for _, e := range st.Events() {
		if e.Pool == "agh" && e.Kind == kind {
			n++
		}
	}
	return
}

func TestAghWorkerLearnsAndSyncs(t *testing.T) {
	now := time.Now()
	_, aghURL := newAghLog(t,
		aghRow{"a.example.com", "93.184.216.34", now.Add(-time.Minute)},
		aghRow{"other.net", "151.101.1.1", now.Add(-time.Minute)},
	)
	mtURL, state, puts := mtStand(t)
	w, st := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()

	w.tick(ctx)

	snap := w.learned.Snapshot()
	if len(snap["g1"]) != 1 || snap["g1"][0] != "93.184.216.34/32" {
		t.Fatalf("выучено: %v", snap)
	}
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "93.184.216.34/32" {
		t.Fatalf("managed в MT: %v (other.net не матчится)", got)
	}
	if n := atomic.LoadInt32(puts); n != 1 {
		t.Fatalf("PUT count: %d", n)
	}
	status := w.status()
	if !status.Healthy || !status.Enabled || status.Total != 1 || status.Groups["g1"] != 1 {
		t.Fatalf("status: %+v", status)
	}
	if status.Stats == nil || status.Stats.PollOK != 1 || status.Stats.Names != 2 {
		t.Fatalf("stats: %+v", status.Stats)
	}

	// второй тик - те же данные, записи в MT нет
	w.tick(ctx)
	if atomic.LoadInt32(puts) != 1 {
		t.Fatalf("лишний PUT: %d", atomic.LoadInt32(puts))
	}

	// выключение - демонтаж
	if err := st.SetAghSettings(false, aghURL, ""); err != nil {
		t.Fatal(err)
	}
	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("демонтаж: %v", got)
	}
	if w.status().Enabled {
		t.Fatal("статус видит выключение")
	}
}

// кейс владельца 09.12: правило выключили - выученный по нему адрес должен
// уйти из группы следующим тиком (окно антиспама переводим), а не суточным
// age-out
func TestAghWorkerRuleDisabledDropsAddress(t *testing.T) {
	_, aghURL := newAghLog(t, aghRow{"a.example.com", "93.184.216.34", time.Now().Add(-time.Minute)})
	mtURL, state, _ := mtStand(t)
	w, _ := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()

	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 1 {
		t.Fatalf("выучено и записано: %v", got)
	}
	(*state)[0].Rules[0].Enable = false
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()

	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("выключенное правило: адреса должны сняться, остались %v", got)
	}
	if snap := w.learned.Snapshot(); len(snap["g1"]) != 0 {
		t.Fatalf("выученное должно опустеть: %v", snap)
	}
}

// Недоступность AGH - не повод сносить маршруты: правила остаются, статус
// честно показывает болезнь, в журнале событий только смена состояния.
func TestAghWorkerOutageKeepsRules(t *testing.T) {
	l, aghURL := newAghLog(t, aghRow{"a.example.com", "93.184.216.34", time.Now().Add(-time.Minute)})
	mtURL, state, puts := mtStand(t)
	w, st := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()
	w.tick(ctx)
	if len(aghManagedRules((*state)[0])) != 1 {
		t.Fatal("не выучено")
	}

	l.fail.Store(true)
	for i := 0; i < 5; i++ {
		w.tick(ctx)
	}
	s := w.status()
	if s.Healthy || s.LastError == "" {
		t.Fatalf("болезнь должна быть видна: %+v", s)
	}
	if len(aghManagedRules((*state)[0])) != 1 || atomic.LoadInt32(puts) != 1 {
		t.Fatal("сбой AGH не должен трогать правила в MT")
	}
	if n := eventsOf(st, "poll"); n != 1 {
		t.Fatalf("в журнал - одно событие о сбое, не по событию на тик: %d", n)
	}

	l.fail.Store(false)
	w.tick(ctx)
	if s := w.status(); !s.Healthy || s.LastError != "" {
		t.Fatalf("после восстановления: %+v", s)
	}
	if n := eventsOf(st, "poll"); n != 2 {
		t.Fatalf("сбой + восстановление = 2 события, а %d", n)
	}
}

func TestAghWorkerStartsDisabledAndDemounts(t *testing.T) {
	_, aghURL := newAghLog(t)
	mtURL, state, _ := mtStand(t)
	// managed-правила остались с прошлого прогона, интеграция выключена
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{
		ID: "sn", Type: "subnet", Rule: "93.184.216.34/32", Name: "agh", Enable: true,
	})
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(false, aghURL, ""); err != nil {
		t.Fatal(err)
	}
	mtClient := magitrickle.New(mtURL)
	w := newAghWorker(st, mtClient, cascade.New(st, mtClient))

	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("старт при выключенной интеграции должен дотянуть демонтаж: %v", got)
	}
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("демонтаж не должен возвращаться: %v", got)
	}
}

func TestAghWorkerURLChangeResets(t *testing.T) {
	_, aghURL := newAghLog(t, aghRow{"a.example.com", "93.184.216.34", time.Now().Add(-time.Minute)})
	_, agh2URL := newAghLog(t) // второй AGH с пустым журналом
	mtURL, state, _ := mtStand(t)
	w, st := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()
	w.tick(ctx)
	if len(aghManagedRules((*state)[0])) != 1 {
		t.Fatal("научился")
	}
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()

	// смена адреса - таблица, курсор и выученное пересобраны с нуля (пусто)
	if err := st.SetAghSettings(true, agh2URL, ""); err != nil {
		t.Fatal(err)
	}
	w.tick(ctx)
	if snap := w.learned.Snapshot(); len(snap["g1"]) != 0 {
		t.Fatalf("после смены адреса: %v", snap)
	}
	if len(aghManagedRules((*state)[0])) != 0 {
		t.Fatal("managed-правила сняты после пересборки")
	}
}

// Адрес, накрытый подсетью пользователя в этой же группе, отдельным /32 не
// пишем; в чужой группе подсеть ничего не решает.
func TestAghWorkerSkipsAddressCoveredByUserSubnet(t *testing.T) {
	now := time.Now()
	_, aghURL := newAghLog(t,
		aghRow{"a.example.com", "93.184.216.34", now.Add(-time.Minute)},
		aghRow{"b.example.com", "151.101.1.1", now.Add(-time.Minute)},
	)
	mtURL, state, _ := mtStand(t)
	(*state)[0].Rules = append((*state)[0].Rules,
		magitrickle.Rule{ID: "u1", Type: "subnet", Rule: "93.184.216.0/24", Enable: true},
		magitrickle.Rule{ID: "u2", Type: "subnet", Rule: "151.101.0.0/16", Enable: false}, // выключено - не накрывает
	)
	w, _ := newTestAghWorker(t, aghURL, mtURL)
	w.tick(context.Background())
	got := aghManagedRules((*state)[0])
	if len(got) != 1 || got[0] != "151.101.1.1/32" {
		t.Fatalf("managed: %v", got)
	}
}

// Потолок группы (256) оставляет самые свежие адреса и не дёргает набор
// между тиками: без изменений в DNS записей в MT нет.
func TestAghWorkerGroupCapKeepsNewestAndIsStable(t *testing.T) {
	now := time.Now()
	var rows []aghRow
	for i := 0; i < 300; i++ {
		rows = append(rows, aghRow{
			fmt.Sprintf("v%d.example.com", i), fmt.Sprintf("20.%d.%d.1", i/250, i%250),
			now.Add(-time.Duration(300-i) * time.Minute / 2),
		})
	}
	_, aghURL := newAghLog(t, rows...)
	mtURL, state, puts := mtStand(t)
	w, _ := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()

	w.tick(ctx)
	got := aghManagedRules((*state)[0])
	if len(got) != 256 {
		t.Fatalf("потолок группы: %d", len(got))
	}
	set := map[string]bool{}
	for _, c := range got {
		set[c] = true
	}
	if !set["20.1.49.1/32"] { // i=299 - самый свежий
		t.Fatal("самый свежий адрес вытеснен")
	}
	if set["20.0.0.1/32"] { // i=0 - самый давний
		t.Fatal("самый давний адрес должен был уйти")
	}
	for i := 0; i < 4; i++ {
		w.tick(ctx)
	}
	if n := atomic.LoadInt32(puts); n != 1 {
		t.Fatalf("набор над потолком дёргается между тиками: PUT %d", n)
	}
}

func TestAghWorkerBadSettingsReportedNotPolled(t *testing.T) {
	mtURL, _, _ := mtStand(t)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(true, "", ""); err == nil {
		t.Fatal("включить без адреса нельзя")
	}
	if err := st.SetAghSettings(true, "http://192.168.1.2:3000/control/querylog?limit=1000", ""); err != nil {
		t.Fatal(err)
	}
	if _, url, _ := st.AghSettings(); url != "http://192.168.1.2:3000" {
		t.Fatalf("адрес приводится к базовому: %q", url)
	}
	if err := st.SetAghSettings(true, "http://x", "не-base64"); err == nil {
		t.Fatal("битые учётные данные должны отвергаться")
	}
	mtClient := magitrickle.New(mtURL)
	w := newAghWorker(st, mtClient, cascade.New(st, mtClient))
	w.Kick()
	w.Kick() // повторный kick не блокирует
}
