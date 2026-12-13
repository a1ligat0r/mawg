package rotator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"mawg/internal/cascade"
	"mawg/internal/magitrickle"
	"mawg/internal/store"
)

// стенд: agh-демон с нарастающей таблицей + MT с одной доменной группой
func aghStands(t *testing.T) (aghURL, mtURL string, mtState *[]magitrickle.Group, puts *int32) {
	t.Helper()
	magitrickle.SetShadowStorage(nil, nil)
	var seq atomic.Uint64
	aghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Write([]byte("ok\n"))
		case "/api/v1/exclude-subnets":
			if r.Method != http.MethodPut {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/api/v1/dump":
			s := seq.Add(1)
			entries := []map[string]any{
				{"name": "a.example.com", "ip": "1.2.3.4", "cidr": "1.2.3.4/32", "family": 4, "last_seen": time.Now().Unix()},
			}
			if s > 1 {
				entries = append(entries,
					map[string]any{"name": "other.net", "ip": "5.6.7.8", "cidr": "5.6.7.8/32", "family": 4, "last_seen": time.Now().Unix()})
			}
			json.NewEncoder(w).Encode(map[string]any{
				"epoch": 1, "seq": s, "full": r.URL.Query().Get("since") == "0", "entries": entries,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(aghSrv.Close)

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
	return aghSrv.URL, mt.URL, state, &putCount
}

func newTestAghWorker(t *testing.T, aghURL, mtURL string) (*aghWorker, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(true, aghURL, "http://agh.test/control/querylog?limit=1000", ""); err != nil {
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

func TestAghWorkerLearnsAndSyncs(t *testing.T) {
	aghURL, mtURL, state, puts := aghStands(t)
	w, st := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()

	w.tick(ctx)

	snap := w.learned.Snapshot()
	if len(snap["g1"]) != 1 || snap["g1"][0] != "1.2.3.4/32" {
		t.Fatalf("выучено: %v", snap)
	}
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "1.2.3.4/32" {
		t.Fatalf("managed в MT: %v", got)
	}
	// other.net не матчится - второго адреса быть не должно
	if got := aghManagedRules((*state)[0]); len(got) != 1 {
		t.Fatalf("лишний адрес: %v", got)
	}
	stops := atomic.LoadInt32(puts)
	if stops != 1 {
		t.Fatalf("PUT count: %d", stops)
	}
	status := w.status()
	if !status.Healthy || !status.Enabled || status.Total != 1 || status.Groups["g1"] != 1 {
		t.Fatalf("status: %+v", status)
	}

	// второй тик: other.net появился в дельте, но не в правилах группы - без записи
	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 1 {
		t.Fatalf("после второго тика: %v", got)
	}
	if atomic.LoadInt32(puts) != 1 {
		t.Fatalf("лишний PUT: %d", atomic.LoadInt32(puts))
	}

	// выключение - демонтаж
	if err := st.SetAghSettings(false, aghURL, "http://agh.test/control/querylog?limit=1000", ""); err != nil {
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

// кейс владельца 09.12: правило выключили - выученный по нему адрес
// должен уйти из группы следующим тиком ( окно антиспама надо перевести),
// а не суточным age-out
func TestAghWorkerRuleDisabledDropsAddress(t *testing.T) {
	aghURL, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()

	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "1.2.3.4/32" {
		t.Fatalf("выучено и записано: %v", got)
	}

	// выключаем единственное доменное правило группы (regex вне stdlib
	// в матчинге не участвует) - матчер пустеет
	(*state)[0].Rules[0].Enable = false
	// окно антиспама: переводишь часы за 2 минуты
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

func TestAghWorkerSickSupervision(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(dead.Close)
	_, mtURL, state, _ := aghStands(t)
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{
		ID: "sn", Type: "subnet", Rule: "1.2.3.4/32", Name: "agh", Enable: true,
	})
	w, _ := newTestAghWorker(t, dead.URL, mtURL)
	ctx := context.Background()

	var restarts int32
	w.Restart = func(ctx context.Context) error { atomic.AddInt32(&restarts, 1); return nil }
	w.BinPresent = func() bool { return true }

	w.tick(ctx)
	w.tick(ctx)
	if atomic.LoadInt32(&restarts) != 0 {
		t.Fatal("рано рестартовать")
	}
	w.tick(ctx) // третий больной тик - рестарт
	if atomic.LoadInt32(&restarts) != 1 {
		t.Fatalf("рестарты: %d", atomic.LoadInt32(&restarts))
	}
	if w.status().Healthy {
		t.Fatal("болезнь видна в статусе")
	}
	// бюджет: ещё три больных тика - второй рестарт, дальше окно ещё позволяет,
	// но не бесконечно: 6 в час
	for i := 0; i < 9; i++ {
		w.tick(ctx)
	}
	if n := atomic.LoadInt32(&restarts); n > aghRestartCap {
		t.Fatalf("бюджет превышен: %d", n)
	}
	// выключенная интеграция не рестартует
	if err := w.store.SetAghSettings(false, dead.URL, "http://agh.test/control/querylog?limit=1000", ""); err != nil {
		t.Fatal(err)
	}
	before := atomic.LoadInt32(&restarts)
	for i := 0; i < 6; i++ {
		w.tick(ctx)
	}
	if atomic.LoadInt32(&restarts) != before {
		t.Fatal("выключенный agh не рестартуем")
	}
}

func TestAghWorkerStartsDisabledAndDemounts(t *testing.T) {
	aghURL, mtURL, state, _ := aghStands(t)
	// managed-правила остались с прошлого прогона, интеграция выключена
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{
		ID: "sn", Type: "subnet", Rule: "1.2.3.4/32", Name: "agh", Enable: true,
	})
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(false, aghURL, "http://agh.test/control/querylog?limit=1000", ""); err != nil {
		t.Fatal(err)
	}
	mtClient := magitrickle.New(mtURL)
	w := newAghWorker(st, mtClient, cascade.New(st, mtClient))

	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("старт при выключенной интеграции должен дотянуть демонтаж: %v", got)
	}
	// повторные тики не дёргают демонтаж зря
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("демонтаж не должен возвращаться: %v", got)
	}
}

func TestAghWorkerURLChangeResets(t *testing.T) {
	aghURL, mtURL, state, _ := aghStands(t)
	// второй живой agh с пустой таблицей и другой эпохой
	var empty atomic.Int64
	agh2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Write([]byte("ok\n"))
		case "/api/v1/dump":
			json.NewEncoder(w).Encode(map[string]any{
				"epoch": 9, "seq": empty.Add(1), "full": true, "entries": []map[string]any{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(agh2.Close)

	w, st := newTestAghWorker(t, aghURL, mtURL)
	ctx := context.Background()
	w.tick(ctx)
	if len(aghManagedRules((*state)[0])) != 1 {
		t.Fatal("научился")
	}
	// окно антиспама: переводим часы за 2 минуты
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	// смена адреса - курсор сброшен, выученное пересобрано с нуля (пусто)
	if err := st.SetAghSettings(true, agh2.URL, "http://agh.test/control/querylog?limit=1000", ""); err != nil {
		t.Fatal(err)
	}
	w.tick(ctx)
	snap := w.learned.Snapshot()
	if len(snap["g1"]) != 0 {
		t.Fatalf("после смены адреса: %v", snap)
	}
	if len(aghManagedRules((*state)[0])) != 0 {
		t.Fatal("managed-правила сняты после пересборки")
	}
}

// A manual stop must suppress supervisor restarts until an explicit start.
func TestAghWorkerManualStopBlocksSupervision(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(dead.Close)
	_, mtURL, _, _ := aghStands(t)
	w, _ := newTestAghWorker(t, dead.URL, mtURL)
	var restarts int32
	w.Restart = func(ctx context.Context) error { atomic.AddInt32(&restarts, 1); return nil }
	w.BinPresent = func() bool { return true }

	w.markManuallyStopped()
	for i := 0; i < aghSickTicks*3; i++ {
		w.tick(context.Background())
	}
	if got := atomic.LoadInt32(&restarts); got != 0 {
		t.Fatalf("ручная остановка не должна запускать надзорный рестарт: %d", got)
	}
	if !w.status().ManuallyStopped {
		t.Fatal("статус должен показывать ручную остановку")
	}

	w.allowManualStart()
	for i := 0; i < aghSickTicks; i++ {
		w.tick(context.Background())
	}
	if got := atomic.LoadInt32(&restarts); got != 1 {
		t.Fatalf("после явного старта надзор должен снова работать, рестарты: %d", got)
	}
	if w.status().ManuallyStopped {
		t.Fatal("флаг ручной остановки должен сброситься")
	}
}

func TestAghExcludedSubnetsUsesOnlyEnabledBroadUserRules(t *testing.T) {
	groups := []magitrickle.Group{
		{ID: "on", Enable: true, Rules: []magitrickle.Rule{
			{Type: "subnet", Rule: "10.44.112.0/22", Enable: true},
			{Type: "subnet", Rule: "198.51.100.1/32", Enable: true},
			{Type: "subnet", Rule: "192.0.2.0/24", Enable: false},
			{Type: "subnet", Rule: "10.0.0.0/8", Name: cascade.AghRuleName, Enable: true},
		}},
		{ID: "off", Enable: false, Rules: []magitrickle.Rule{
			{Type: "subnet", Rule: "172.16.0.0/12", Enable: true},
		}},
	}
	got := aghExcludedSubnets(groups)
	if len(got) != 1 || got[0] != "10.44.112.0/22" {
		t.Fatalf("excluded subnets = %v", got)
	}
}
