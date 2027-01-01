package rotator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mawg/internal/agh"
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
	w := newAghWorker(st, mtClient, casc)
	w.BinPresent = func() bool { return true } // коллектор «установлен»
	return w, st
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

// collector - управляемый стенд коллектора: полный дамп в заданном порядке,
// счётчики запросов, тело последнего PUT фильтра.
type collector struct {
	mu          sync.Mutex
	entries     []map[string]any
	shuffle     bool
	healthy     atomic.Bool
	filterPuts  []string
	filterCode  int
	dumps       int32
	shuffleSeed int64
	// фильтр доменов: api > 0 включает /version, /stats и PUT /domain-filter у стенда
	api          int
	activeRev    string
	domainBodies []string
	domainCode   int
}

func newCollector(t *testing.T) (*collector, string) {
	t.Helper()
	c := &collector{filterCode: 200}
	c.healthy.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			if !c.healthy.Load() {
				http.Error(w, "down", 503)
				return
			}
			w.Write([]byte("ok\n"))
		case "/api/v1/exclude-subnets":
			b, _ := io.ReadAll(r.Body)
			c.mu.Lock()
			c.filterPuts = append(c.filterPuts, string(b))
			code := c.filterCode
			c.mu.Unlock()
			w.WriteHeader(code)
		case "/api/v1/version":
			c.mu.Lock()
			api := c.api
			c.mu.Unlock()
			if api == 0 {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"name":"agh-for-mawg","version":"test","api":%d}`, api)
		case "/api/v1/stats":
			c.mu.Lock()
			api, rev := c.api, c.activeRev
			c.mu.Unlock()
			if api == 0 {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"poll_ok":1,"domain_filter":{"mode":"list","patterns":1,"rev":%q}}`, rev)
		case "/api/v1/domain-filter":
			b, _ := io.ReadAll(r.Body)
			c.mu.Lock()
			c.domainBodies = append(c.domainBodies, string(b))
			code := c.domainCode
			if code == 0 {
				code = 200
			}
			if code == 200 {
				for _, ln := range strings.Split(string(b), "\n") {
					if strings.HasPrefix(ln, "rev ") {
						c.activeRev = strings.TrimPrefix(ln, "rev ")
					}
				}
			}
			c.mu.Unlock()
			w.WriteHeader(code)
		case "/api/v1/dump":
			atomic.AddInt32(&c.dumps, 1)
			c.mu.Lock()
			list := append([]map[string]any(nil), c.entries...)
			if c.shuffle {
				c.shuffleSeed++
				rand.New(rand.NewSource(c.shuffleSeed)).Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			}
			c.mu.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"epoch": 1, "seq": 1, "full": true, "entries": list})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return c, srv.URL
}

func (c *collector) set(entries ...map[string]any) {
	c.mu.Lock()
	c.entries = entries
	c.mu.Unlock()
}

func entry(name, ip string, seen int64) map[string]any {
	return map[string]any{"name": name, "ip": ip, "cidr": ip + "/32", "family": 4, "last_seen": seen}
}

func TestAghWorkerNotInstalledStaysQuiet(t *testing.T) {
	c, url := newCollector(t)
	c.healthy.Store(false)
	_, mtURL, _, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	w.BinPresent = func() bool { return false }
	var restarts int32
	w.Restart = func(context.Context) error { atomic.AddInt32(&restarts, 1); return nil }
	for i := 0; i < 6; i++ {
		w.tick(context.Background())
	}
	if st := w.status(); st.LastError != "" || st.Healthy {
		t.Fatalf("коллектор не установлен - никаких «демон не отвечает»: %+v", st)
	}
	if atomic.LoadInt32(&restarts) != 0 || atomic.LoadInt32(&c.dumps) != 0 {
		t.Fatal("неустановленный коллектор не опрашиваем и не рестартуем")
	}
}

// Прежние версии mawg заливали в коллектор подсети всех групп: он фильтровал
// глобально. Теперь покрытие считается по группам в mawg, а старый фильтр
// снимается один раз.
func TestAghWorkerClearsLegacyFilterOnce(t *testing.T) {
	c, url := newCollector(t)
	c.set(entry("a.example.com", "93.184.216.34", time.Now().Unix()))
	_, mtURL, _, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	for i := 0; i < 3; i++ {
		w.tick(context.Background())
	}
	c.mu.Lock()
	puts := append([]string(nil), c.filterPuts...)
	c.mu.Unlock()
	if len(puts) != 1 || puts[0] != "" {
		t.Fatalf("ждали один PUT с пустым списком, получили %q", puts)
	}

	// старый коллектор без эндпоинта: 404 - снимать нечего, больше не стучимся
	c2, url2 := newCollector(t)
	c2.filterCode = 404
	_, mt2, _, _ := aghStands(t)
	w2, _ := newTestAghWorker(t, url2, mt2)
	for i := 0; i < 3; i++ {
		w2.tick(context.Background())
	}
	c2.mu.Lock()
	n := len(c2.filterPuts)
	c2.mu.Unlock()
	if n != 1 {
		t.Fatalf("404 - один запрос, а не по запросу на тик: %d", n)
	}
	if st := w2.status(); st.LastError != "" {
		t.Fatalf("404 фильтра - не ошибка опроса: %q", st.LastError)
	}
}

// Дамп полный и порядок строк в нём может меняться (коллектор удаляет просроченные
// swap-ом). Выученное над потолком группы (256) не должно из-за этого дёргаться:
// каждый дрейф - лишний PUT и пересборка правил в MagiTrickle.
func TestAghWorkerGroupCapStableUnderReordering(t *testing.T) {
	c, url := newCollector(t)
	now := time.Now().Unix()
	var list []map[string]any
	for i := 0; i < 300; i++ {
		list = append(list, entry(fmt.Sprintf("v%d.example.com", i), fmt.Sprintf("20.%d.%d.1", i/250, i%250), now-int64(300-i)*60))
	}
	c.set(list...)
	c.shuffle = true
	_, mtURL, state, puts := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	// часы переводятся за окно антиспама на каждом тике: иначе окно само
	// скрывало бы дрейф набора, а тест ничего бы не доказывал
	// (при случайном порядке строк неотсортированное выученное ошибается примерно в
	// каждом седьмом тике, поэтому тиков много)
	base := time.Now()
	for i := 0; i < 60; i++ {
		at := base.Add(time.Duration(i) * (aghSyncMinInterval + time.Second))
		w.mu.Lock()
		w.now = func() time.Time { return at }
		w.mu.Unlock()
		w.tick(context.Background())
	}
	got := aghManagedRules((*state)[0])
	if len(got) != 256 {
		t.Fatalf("потолок группы: %d", len(got))
	}
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	if !set["20.1.49.1/32"] || set["20.0.0.1/32"] {
		t.Fatal("потолок должен оставлять самые свежие адреса")
	}
	if n := atomic.LoadInt32(puts); n != 1 {
		t.Fatalf("набор дёргается при смене порядка строк дампа: PUT %d", n)
	}
}

// Правило sniq: адрес живёт сутки с последнего замечания. Коллектор забыл пару
// (его таблица ограничена, он перезапускался) - это не повод снимать правило:
// иначе оно умирало бы раньше суток. Снимает только age-out от метки времени из журнала.
func TestAghWorkerRuleLivesADayAfterLastSeenEvenIfCollectorForgot(t *testing.T) {
	c, url := newCollector(t)
	base := time.Now()
	c.set(entry("a.example.com", "93.184.216.34", base.Unix()), entry("b.example.com", "93.184.216.35", base.Unix()))
	_, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	at := func(d time.Duration) {
		now := base.Add(d)
		w.learned.SetClock(func() time.Time { return now })
		w.mu.Lock()
		w.now = func() time.Time { return now }
		w.mu.Unlock()
	}
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("выучено: %v", got)
	}

	// коллектор забыл b (вытеснение/перезапуск): через окно антиспама правило на месте
	c.set(entry("a.example.com", "93.184.216.34", base.Unix()))
	at(5 * time.Minute)
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("то, что забыл коллектор, живёт сутки с последнего замечания: %v", got)
	}
	// 23 часа спустя - живо; 25 часов - age-out
	at(23 * time.Hour)
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("через 23 ч адреса живы: %v", got)
	}
	at(25 * time.Hour)
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("через 25 ч без новых запросов адреса снимаются: %v", got)
	}
}

// Новый запрос (метка из журнала сдвинулась) продлевает жизнь: сутки считаются
// от ПОСЛЕДНЕГО замечания, а не от первого.
func TestAghWorkerRequeryExtendsLifetime(t *testing.T) {
	c, url := newCollector(t)
	base := time.Now()
	c.set(entry("a.example.com", "93.184.216.34", base.Unix()))
	_, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	at := func(d time.Duration) {
		now := base.Add(d)
		w.learned.SetClock(func() time.Time { return now })
		w.mu.Lock()
		w.now = func() time.Time { return now }
		w.mu.Unlock()
	}
	w.tick(context.Background())

	at(20 * time.Hour) // адрес запросили снова
	c.set(entry("a.example.com", "93.184.216.34", base.Add(20*time.Hour).Unix()))
	w.tick(context.Background())

	c.set()            // коллектор всё забыл
	at(30 * time.Hour) // 30 ч от первого замечания, но всего 10 ч от последнего
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 1 {
		t.Fatalf("повторный запрос продлевает жизнь на сутки: %v", got)
	}
	at(46 * time.Hour) // 26 ч от последнего
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("через сутки после последнего замечания снимается: %v", got)
	}
}

// Группа заполнена (256 адресов), коллектор перезапустился и в дампе остались только
// более старые адреса: они не должны вытеснять свежие, которые у mawg уже выучены.
func TestAghWorkerFullGroupRejectsOlderStragglers(t *testing.T) {
	c, url := newCollector(t)
	now := time.Now().Unix()
	mk := func(from, to int) []map[string]any {
		var out []map[string]any
		for i := from; i < to; i++ {
			out = append(out, entry(fmt.Sprintf("v%d.example.com", i), fmt.Sprintf("20.%d.%d.1", i/250, i%250), now-int64(1000-i)*60))
		}
		return out
	}
	c.set(mk(100, 356)...) // 256 адресов: ровно потолок группы
	_, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	w.tick(context.Background())
	before := aghManagedRules((*state)[0])
	if len(before) != 256 {
		t.Fatalf("группа заполнена: %d", len(before))
	}

	c.set(mk(0, 100)...) // коллектор «забыл» свежие, остались только давние
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(context.Background())
	after := aghManagedRules((*state)[0])
	if len(after) != 256 {
		t.Fatalf("набор изменился: %d", len(after))
	}
	set := map[string]bool{}
	for _, a := range after {
		set[a] = true
	}
	for _, b := range before {
		if !set[b] {
			t.Fatalf("давний адрес вытеснил свежий выученный: пропал %s", b)
		}
	}
}

// Адрес под подсетью пользователя в той же группе отдельным /32 не пишем;
// подсеть чужой группы ничего не решает (домен из своей группы не должен
// терять маршрут из-за чужой подсети).
func TestAghWorkerCoveredByUserSubnetPerGroup(t *testing.T) {
	c, url := newCollector(t)
	now := time.Now().Unix()
	c.set(entry("a.example.com", "93.184.216.34", now), entry("b.example.com", "151.101.1.1", now))
	_, mtURL, state, _ := aghStands(t)
	(*state)[0].Rules = append((*state)[0].Rules,
		magitrickle.Rule{ID: "u1", Type: "subnet", Rule: "93.184.216.0/24", Enable: true},
		magitrickle.Rule{ID: "u2", Type: "subnet", Rule: "151.101.0.0/16", Enable: false})
	*state = append(*state, magitrickle.Group{ID: "g2", Name: "чужая", Interface: "wg1", Enable: true,
		Rules: []magitrickle.Rule{{ID: "x1", Type: "subnet", Rule: "151.101.0.0/16", Enable: true}}})
	w, _ := newTestAghWorker(t, url, mtURL)
	w.tick(context.Background())
	got := aghManagedRules((*state)[0])
	if len(got) != 1 || got[0] != "151.101.1.1/32" {
		t.Fatalf("g1: %v (93.184.216.34 накрыт своей подсетью, 151.101.1.1 - только чужой)", got)
	}
}

// «Выключено» значит не работает: автозапуск роутера поднимает демон при
// загрузке, и его гасит поллер (один раз до следующего включения).
func TestAghWorkerDisabledStopsDaemonOnce(t *testing.T) {
	c, url := newCollector(t)
	_, mtURL, _, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	var stops int32
	w.Stop = func(context.Context) error { atomic.AddInt32(&stops, 1); c.healthy.Store(false); return nil }
	if err := st.SetAghSettings(false, url, "http://agh.test", ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		w.tick(context.Background())
	}
	if n := atomic.LoadInt32(&stops); n != 1 {
		t.Fatalf("демон выключенной интеграции гасится один раз: %d", n)
	}
	if st := w.status(); st.LastError != "" {
		t.Fatalf("у выключенной интеграции нет ошибок: %q", st.LastError)
	}
	// пользователь запустил вручную - не мешаем
	c.healthy.Store(true)
	w.tick(context.Background())
	if atomic.LoadInt32(&stops) != 1 {
		t.Fatal("после ручного запуска повторно не гасим")
	}
	// включили и выключили снова - гасим снова
	st.SetAghSettings(true, url, "http://agh.test", "")
	w.tick(context.Background())
	st.SetAghSettings(false, url, "http://agh.test", "")
	w.tick(context.Background())
	if atomic.LoadInt32(&stops) != 2 {
		t.Fatalf("после нового выключения гасим снова: %d", atomic.LoadInt32(&stops))
	}
}

// Ручная остановка хранится в настройках: рестарт mawg не оживляет коллектор,
// который пользователь остановил.
func TestAghManualStopSurvivesMawgRestart(t *testing.T) {
	_, mtURL, _, _ := aghStands(t)
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAghSettings(true, "http://127.0.0.1:1", "http://agh.test", ""); err != nil {
		t.Fatal(err)
	}
	mt := magitrickle.New(mtURL)
	w := newAghWorker(st, mt, cascade.New(st, mt))
	w.markManuallyStopped()

	st2, err := store.Open(dir) // «перезапуск mawg»
	if err != nil {
		t.Fatal(err)
	}
	w2 := newAghWorker(st2, mt, cascade.New(st2, mt))
	var restarts int32
	w2.Restart = func(context.Context) error { atomic.AddInt32(&restarts, 1); return nil }
	w2.BinPresent = func() bool { return true }
	for i := 0; i < aghSickTicks*3; i++ {
		w2.tick(context.Background())
	}
	if atomic.LoadInt32(&restarts) != 0 || !w2.status().ManuallyStopped {
		t.Fatalf("остановленный вручную коллектор не оживляем: рестартов %d", atomic.LoadInt32(&restarts))
	}
}

// Переключатель области учёта подсетей пользователя: "group" - только группа,
// где сработал домен; "all" - любая включённая группа. Подсеть выключенной
// группы не накрывает ничего.
func TestAghWorkerCoverScopeSwitch(t *testing.T) {
	setup := func(scope string) []string {
		c, url := newCollector(t)
		now := time.Now().Unix()
		c.set(entry("a.example.com", "93.184.216.34", now), entry("b.example.com", "151.101.1.1", now), entry("c.example.com", "20.1.2.3", now))
		_, mtURL, state, _ := aghStands(t)
		(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "own", Type: "subnet", Rule: "20.1.0.0/16", Enable: true})
		*state = append(*state,
			magitrickle.Group{ID: "g2", Name: "чужая", Interface: "wg1", Enable: true,
				Rules: []magitrickle.Rule{{ID: "x1", Type: "subnet", Rule: "151.101.0.0/16", Enable: true}}},
			magitrickle.Group{ID: "g3", Name: "выключенная", Interface: "wg2", Enable: false,
				Rules: []magitrickle.Rule{{ID: "x2", Type: "subnet", Rule: "93.184.216.0/24", Enable: true}}})
		w, st := newTestAghWorker(t, url, mtURL)
		if scope != "" {
			if err := st.SetAghCoverScope(scope); err != nil {
				t.Fatal(err)
			}
		}
		w.tick(context.Background())
		return aghManagedRules((*state)[0])
	}
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}

	group := setup("") // по умолчанию - группа домена
	if !has(group, "93.184.216.34/32") || !has(group, "151.101.1.1/32") || has(group, "20.1.2.3/32") {
		t.Fatalf("group: подсеть чужой группы адрес не накрывает, своя - накрывает: %v", group)
	}
	all := setup("all")
	if has(all, "151.101.1.1/32") {
		t.Fatalf("all: подсеть включённой чужой группы накрывает адрес: %v", all)
	}
	if !has(all, "93.184.216.34/32") {
		t.Fatalf("all: подсеть выключенной группы не должна накрывать: %v", all)
	}
	if has(all, "20.1.2.3/32") {
		t.Fatalf("all: своя подсеть накрывает по-прежнему: %v", all)
	}
}

// ---- один адрес - одно правило agh в режиме «все группы» ----

func dupStand(t *testing.T, scope string, topWins bool) (*aghWorker, *collector, *[]magitrickle.Group, *store.Store) {
	t.Helper()
	c, url := newCollector(t)
	_, mtURL, state, _ := aghStands(t)
	*state = append(*state, magitrickle.Group{ID: "g2", Name: "вторая", Interface: "wg1", Enable: true,
		Rules: []magitrickle.Rule{{ID: "n2", Type: "namespace", Rule: "other.org", Enable: true}}})
	w, st := newTestAghWorker(t, url, mtURL)
	w.topWins = func() bool { return topWins }
	if scope != "" {
		if err := st.SetAghCoverScope(scope); err != nil {
			t.Fatal(err)
		}
	}
	return w, c, state, st
}

func hasRule(g magitrickle.Group, cidr string) bool {
	for _, r := range aghManagedRules(g) {
		if r == cidr {
			return true
		}
	}
	return false
}

func TestAghWorkerAllScopeWritesAddressToOneGroupOnly(t *testing.T) {
	now := time.Now().Unix()
	shared := "93.184.216.34"
	dump := []map[string]any{
		entry("a.example.com", shared, now), entry("b.other.org", shared, now),
		entry("c.example.com", "151.101.1.1", now), entry("d.other.org", "20.5.6.7", now),
	}
	cases := []struct {
		name           string
		scope          string
		topWins        bool
		wantG1, wantG2 map[string]bool
	}{
		{"all, верхняя побеждает (rev25+)", "all", true,
			map[string]bool{shared + "/32": true, "151.101.1.1/32": true}, map[string]bool{"20.5.6.7/32": true}},
		{"all, нижняя побеждает (rev24/апстрим)", "all", false,
			map[string]bool{"151.101.1.1/32": true}, map[string]bool{shared + "/32": true, "20.5.6.7/32": true}},
		{"group - у каждой группы домена свой экземпляр", "group", true,
			map[string]bool{shared + "/32": true, "151.101.1.1/32": true}, map[string]bool{shared + "/32": true, "20.5.6.7/32": true}},
	}
	for _, c := range cases {
		w, col, state, _ := dupStand(t, c.scope, c.topWins)
		col.set(dump...)
		w.tick(context.Background())
		check := func(g magitrickle.Group, want map[string]bool) {
			got := aghManagedRules(g)
			if len(got) != len(want) {
				t.Errorf("%s: %s: %v, ждали %v", c.name, g.ID, got, want)
				return
			}
			for _, r := range got {
				if !want[r] {
					t.Errorf("%s: %s: лишнее %s в %v", c.name, g.ID, r, got)
				}
			}
		}
		check((*state)[0], c.wantG1)
		check((*state)[1], c.wantG2)
	}
}

// Уже записанные дубли (режим «группа» или более ранняя версия) убираются при переходе на
// «все группы»: остаётся приоритетная группа.
func TestAghWorkerAllScopeRemovesExistingDuplicates(t *testing.T) {
	now := time.Now().Unix()
	w, col, state, st := dupStand(t, "group", true)
	col.set(entry("a.example.com", "93.184.216.34", now), entry("b.other.org", "93.184.216.34", now))
	w.tick(context.Background())
	if !hasRule((*state)[0], "93.184.216.34/32") || !hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("в режиме group дубль есть в обеих группах: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
	if err := st.SetAghCoverScope("all"); err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(context.Background())
	if !hasRule((*state)[0], "93.184.216.34/32") || hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("после перехода на all адрес только у верхней группы: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
}

// Адрес держит приоритетная группа, даже когда в журнале его теперь запрашивает только
// домен менее приоритетной: сутки с последнего замечания идут и для неё, дубль не нужен.
func TestAghWorkerAllScopeHolderKeepsAddress(t *testing.T) {
	now := time.Now().Unix()
	w, col, state, _ := dupStand(t, "all", true)
	col.set(entry("a.example.com", "93.184.216.34", now))
	w.tick(context.Background())
	col.set(entry("b.other.org", "93.184.216.34", now+60)) // теперь только домен второй группы
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(context.Background())
	if !hasRule((*state)[0], "93.184.216.34/32") || hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("адрес остаётся у держателя, дубля нет: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
}

// /32 от sniq в другой группе в режиме «все группы» тоже считается «уже есть».
func TestAghWorkerAllScopeCountsSniqRulesOfOtherGroups(t *testing.T) {
	now := time.Now().Unix()
	for _, c := range []struct {
		scope string
		want  bool
	}{{"all", false}, {"group", true}} {
		w, col, state, _ := dupStand(t, c.scope, true)
		(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "sq", Type: "subnet", Rule: "93.184.216.34/32", Name: "sniq", Enable: true})
		col.set(entry("b.other.org", "93.184.216.34", now))
		w.tick(context.Background())
		if got := hasRule((*state)[1], "93.184.216.34/32"); got != c.want {
			t.Errorf("scope %s: адрес во второй группе = %v, ждали %v", c.scope, got, c.want)
		}
	}
}

// ---- перезапуск mawg и выключенные группы ----

// mawg перезапущен (обновление), коллектор жив, но успел забыть пару (его таблица
// ограничена). Правило agh, которому ещё нет суток, не должно пропасть: новый воркер
// подхватывает уже записанные в MagiTrickle правила.
func TestAghWorkerRestartKeepsRulesCollectorForgot(t *testing.T) {
	c, url := newCollector(t)
	now := time.Now().Unix()
	c.set(entry("a.example.com", "93.184.216.34", now), entry("b.example.com", "93.184.216.35", now-20*3600))
	_, mtURL, state, _ := aghStands(t)
	w, _ := newTestAghWorker(t, url, mtURL)
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("подготовка: %v", got)
	}
	c.set(entry("a.example.com", "93.184.216.34", now)) // коллектор забыл b
	w2, _ := newTestAghWorker(t, url, mtURL)            // «перезапуск mawg»
	w2.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("после перезапуска mawg пропало правило, которому ещё нет суток: %v", got)
	}
	// подхваченное не вечно: сутки с перезапуска без новых запросов - и оно снимается
	base := time.Now()
	at := func(d time.Duration) {
		n := base.Add(d)
		w2.learned.SetClock(func() time.Time { return n })
		w2.mu.Lock()
		w2.now = func() time.Time { return n }
		w2.mu.Unlock()
	}
	at(23 * time.Hour)
	w2.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 2 {
		t.Fatalf("через 23 ч подхваченное живо: %v", got)
	}
	c.set(entry("a.example.com", "93.184.216.34", base.Add(24*time.Hour).Unix())) // a запрашивают и сейчас
	at(25 * time.Hour)
	w2.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "93.184.216.34/32" {
		t.Fatalf("через 25 ч забытое снимается, живое (его запрашивают) остаётся: %v", got)
	}
}

// Смена адреса AdGuard Home - это другой источник: правила прежнего не подхватываются заново.
func TestAghWorkerSourceChangeDoesNotResurrectOldRules(t *testing.T) {
	c, url := newCollector(t)
	c.set(entry("a.example.com", "93.184.216.34", time.Now().Unix()))
	_, mtURL, state, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	w.tick(context.Background())
	if len(aghManagedRules((*state)[0])) != 1 {
		t.Fatal("подготовка")
	}
	c2, url2 := newCollector(t) // другой коллектор с пустой таблицей
	_ = c2
	if err := st.SetAghSettings(true, url2, "http://agh2.test", ""); err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(context.Background())
	if got := aghManagedRules((*state)[0]); len(got) != 0 {
		t.Fatalf("правила прежнего источника не должны жить дальше: %v", got)
	}
}

// Режим «все группы»: выключенная группа (пул ушёл в фоллбек) не получает адрес; когда
// приоритетную выключают, адрес переезжает к включённой группе.
func TestAghWorkerAllScopeSkipsDisabledGroupAndFailsOver(t *testing.T) {
	now := time.Now().Unix()
	w, col, state, _ := dupStand(t, "all", true)
	col.set(entry("a.example.com", "93.184.216.34", now), entry("b.other.org", "93.184.216.34", now))
	w.tick(context.Background())
	if !hasRule((*state)[0], "93.184.216.34/32") || hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("обе включены: победила верхняя: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
	(*state)[0].Enable = false // пул верхней группы ушёл в фоллбек
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(context.Background())
	if hasRule((*state)[0], "93.184.216.34/32") || !hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("верхняя выключена: адрес у включённой второй: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
}

// ---- фильтр доменов демона ----

func (c *collector) domainPuts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.domainBodies...)
}

func eventsOf(st *store.Store, kind string) (n int) {
	for _, e := range st.Events() {
		if e.Pool == "agh" && e.Kind == kind {
			n++
		}
	}
	return
}

func filterStand(t *testing.T) (*aghWorker, *collector, *[]magitrickle.Group, *store.Store) {
	t.Helper()
	c, url := newCollector(t)
	c.api = 3
	_, mtURL, state, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	return w, c, state, st
}

// Фильтр отправляется, когда ревизия у демона расходится с нужной, и не отправляется
// на ровном месте; новое правило группы меняет фильтр.
func TestAghWorkerPushesDomainFilterOnlyWhenRevisionDiffers(t *testing.T) {
	w, c, state, _ := filterStand(t)
	ctx := context.Background()
	w.tick(ctx)
	puts := c.domainPuts()
	if len(puts) != 1 || !strings.Contains(puts[0], "suffix example.com\n") || strings.Contains(puts[0], "accept-all") || !strings.HasPrefix(puts[0], "rev ") {
		t.Fatalf("первая отправка: %q", puts)
	}
	// regex вне stdlib в группе (zz(?=x)) не выключает фильтр: в mawg он не совпадает ни с чем
	w.tick(ctx)
	w.tick(ctx)
	if n := len(c.domainPuts()); n != 1 {
		t.Fatalf("ревизия совпала - отправлять нечего: %d", n)
	}
	if st := w.status(); st.FilterMode != "list" || st.FilterPatterns != 1 {
		t.Fatalf("статус: %+v", st)
	}

	// правило добавили - фильтр изменился
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "n9", Type: "namespace", Rule: "other.org", Enable: true},
		magitrickle.Rule{ID: "w9", Type: "wildcard", Rule: "*.googlevideo.com", Enable: true})
	w.tick(ctx)
	puts = c.domainPuts()
	if len(puts) != 2 || !strings.Contains(puts[1], "suffix other.org\n") || !strings.Contains(puts[1], "has googlevideo\n") {
		t.Fatalf("после нового правила: %q", puts)
	}
	// демон перезапустился без файла и забыл фильтр
	c.mu.Lock()
	c.activeRev = ""
	c.mu.Unlock()
	w.tick(ctx)
	if n := len(c.domainPuts()); n != 3 {
		t.Fatalf("демон забыл фильтр - отправить снова: %d", n)
	}
}

func TestAghWorkerDomainFilterSettingAndRegex(t *testing.T) {
	w, c, state, st := filterStand(t)
	ctx := context.Background()
	w.tick(ctx)
	// настройка выключена - демону уходит «принимать всё»
	if err := st.SetAghDomainFilter(false); err != nil {
		t.Fatal(err)
	}
	w.tick(ctx)
	puts := c.domainPuts()
	if len(puts) != 2 || !strings.Contains(puts[1], "accept-all\n") || strings.Contains(puts[1], "suffix") {
		t.Fatalf("выключено: %q", puts)
	}
	if s := w.status(); s.FilterMode != "all" || !strings.Contains(s.FilterReason, "выключен") {
		t.Fatalf("статус: %+v", s)
	}
	st.SetAghDomainFilter(true)
	w.tick(ctx)
	if puts = c.domainPuts(); len(puts) != 3 || !strings.Contains(puts[2], "suffix example.com\n") {
		t.Fatalf("включено снова: %q", puts)
	}
	// regex, который mawg умеет: фильтр не выразить - «принимать всё» с причиной
	(*state)[0].Rules = append((*state)[0].Rules, magitrickle.Rule{ID: "rx", Type: "regex", Rule: `^cdn\d+\.example\.com$`, Enable: true})
	w.tick(ctx)
	puts = c.domainPuts()
	if len(puts) != 4 || !strings.Contains(puts[3], "accept-all\n") {
		t.Fatalf("regex: %q", puts)
	}
	if s := w.status(); s.FilterMode != "all" || !strings.Contains(s.FilterReason, "regex") {
		t.Fatalf("причина: %+v", s)
	}
}

// Старый демон (api < 3) работает как раньше, без фильтра; после его обновления фильтр уходит.
func TestAghWorkerOldDaemonGetsNoFilterUntilUpgraded(t *testing.T) {
	w, c, _, _ := filterStand(t)
	c.mu.Lock()
	c.api = 2
	c.mu.Unlock()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		w.tick(ctx)
	}
	if n := len(c.domainPuts()); n != 0 {
		t.Fatalf("демону api 2 фильтр не отправляется: %d", n)
	}
	if st := w.status(); st.FilterMode != "" {
		t.Fatalf("статус без фильтра: %+v", st)
	}
	c.mu.Lock()
	c.api = 3 // демон обновили
	c.mu.Unlock()
	w.tick(ctx)
	if n := len(c.domainPuts()); n != 1 {
		t.Fatalf("после обновления демона фильтр отправляется: %d", n)
	}
}

// Демон отклонил фильтр: опрос и синк не страдают, повтор на следующем тике, в журнал одно событие.
func TestAghWorkerDomainFilterRejectionIsNotFatal(t *testing.T) {
	w, c, state, st := filterStand(t)
	c.mu.Lock()
	c.domainCode = 400
	c.mu.Unlock()
	c.set(entry("a.example.com", "93.184.216.34", time.Now().Unix()))
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		w.tick(ctx)
	}
	if n := len(c.domainPuts()); n != 3 {
		t.Fatalf("повтор на каждом тике: %d", n)
	}
	if got := aghManagedRules((*state)[0]); len(got) != 1 {
		t.Fatalf("отказ фильтра не должен мешать записи правил: %v", got)
	}
	if n := eventsOf(st, "filter"); n != 1 {
		t.Fatalf("одно и то же сообщение - одно событие, а не по событию на тик: %d", n)
	}
	c.mu.Lock()
	c.domainCode = 200
	c.mu.Unlock()
	w.tick(ctx)
	if puts := c.domainPuts(); len(puts) != 4 {
		t.Fatalf("после починки фильтр принят: %d", len(puts))
	}
}

// ---- опрос доменов (резолв имён из правил групп) ----

type stubResolver struct {
	mu      sync.Mutex
	ips     map[string][]netip.Addr
	fail    bool
	asked   []string
	servers []string // на какие серверы создавался резолвер
}

func (r *stubResolver) LookupA(_ context.Context, n string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, n)
	if r.fail {
		return nil, errors.New("таймаут")
	}
	return r.ips[n], nil
}

func (r *stubResolver) askedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.asked)
}

func probeStub(w *aghWorker, ips map[string]string) *stubResolver {
	r := &stubResolver{ips: map[string][]netip.Addr{}}
	for n, ip := range ips {
		r.ips[n] = []netip.Addr{netip.MustParseAddr(ip)}
	}
	w.newResolver = func(server string) agh.Resolver {
		r.mu.Lock()
		r.servers = append(r.servers, server)
		r.mu.Unlock()
		return r
	}
	return r
}

// Правило группы резолвится и попадает в группу, хотя в журнале этого имени нет; по
// умолчанию опрос выключен.
func TestAghWorkerProbeAddsAddressesMissingFromLog(t *testing.T) {
	_, url := newCollector(t) // дамп пуст
	_, mtURL, state, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	r := probeStub(w, map[string]string{"example.com": "93.184.216.34"})
	ctx := context.Background()

	w.tick(ctx)
	w.probeStep(ctx)
	w.tick(ctx)
	if r.askedCount() != 0 || len(aghManagedRules((*state)[0])) != 0 {
		t.Fatalf("выключенный опрос не спрашивает DNS: %d", r.askedCount())
	}

	if err := st.SetAghProbe(true, ""); err != nil {
		t.Fatal(err)
	}
	w.tick(ctx) // имена из правил
	w.probeStep(ctx)
	if r.askedCount() != 1 || r.asked[0] != "example.com" {
		t.Fatalf("спрошен корень namespace: %v", r.asked)
	}
	// сервер по умолчанию - хост AdGuard Home
	if len(r.servers) != 1 || r.servers[0] != "agh.test:53" {
		t.Fatalf("сервер: %v", r.servers)
	}
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(ctx)
	if got := aghManagedRules((*state)[0]); len(got) != 1 || got[0] != "93.184.216.34/32" {
		t.Fatalf("адрес из пробы в группе: %v", got)
	}
	s := w.status()
	if s.Probe == nil || s.Probe.Names != 1 || s.Probe.Resolved != 1 || s.ProbeServer != "agh.test:53" {
		t.Fatalf("статус: %+v %q", s.Probe, s.ProbeServer)
	}
	// свой сервер - из настроек
	if err := st.SetAghProbe(true, "10.0.0.53:5353"); err != nil {
		t.Fatal(err)
	}
	w.probeStep(ctx) // имя пробовано только что: сеть не дёргаем, но сервер сменился
	if len(r.servers) != 2 || r.servers[1] != "10.0.0.53:5353" {
		t.Fatalf("сервер из настроек: %v", r.servers)
	}
}

// Адреса из проб уступают настоящим наблюдениям: в полной группе они не вытесняют
// то, что пришло из журнала.
func TestAghWorkerProbeDoesNotDisplaceRealAddresses(t *testing.T) {
	c, url := newCollector(t)
	now := time.Now().Unix()
	var list []map[string]any
	for i := 0; i < 256; i++ {
		list = append(list, entry(fmt.Sprintf("v%d.example.com", i), fmt.Sprintf("20.%d.%d.1", i/250, i%250), now-int64(i)))
	}
	c.set(list...)
	_, mtURL, state, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	probeStub(w, map[string]string{"example.com": "93.184.216.34"})
	st.SetAghProbe(true, "")
	ctx := context.Background()
	w.tick(ctx)
	w.probeStep(ctx)
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(ctx)
	got := aghManagedRules((*state)[0])
	if len(got) != 256 || hasRule((*state)[0], "93.184.216.34/32") {
		t.Fatalf("проба не должна вытеснять настоящие адреса: %d, проба внутри=%v", len(got), hasRule((*state)[0], "93.184.216.34/32"))
	}
}

// Режим «все группы»: имя, совпавшее в двух группах, пишется в одну.
func TestAghWorkerProbeRespectsCoverScopeAll(t *testing.T) {
	w, col, state, _ := dupStand(t, "all", true)
	col.set()
	probeStub(w, map[string]string{"example.com": "93.184.216.34", "other.org": "93.184.216.34"})
	w.store.SetAghProbe(true, "")
	ctx := context.Background()
	w.tick(ctx)
	w.probeStep(ctx)
	base := time.Now()
	w.mu.Lock()
	w.now = func() time.Time { return base.Add(aghSyncMinInterval + time.Second) }
	w.mu.Unlock()
	w.tick(ctx)
	if !hasRule((*state)[0], "93.184.216.34/32") || hasRule((*state)[1], "93.184.216.34/32") {
		t.Fatalf("в одной группе: %v / %v", aghManagedRules((*state)[0]), aghManagedRules((*state)[1]))
	}
}

// DNS-сервер не отвечает: одно событие, а не по событию на проход; восстановление - ещё одно.
func TestAghWorkerProbeDNSOutageIsReportedOnce(t *testing.T) {
	_, url := newCollector(t)
	_, mtURL, _, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	r := probeStub(w, map[string]string{"example.com": "93.184.216.34"})
	r.fail = true
	st.SetAghProbe(true, "")
	ctx := context.Background()
	w.tick(ctx)
	w.probeStep(ctx)
	w.probeStep(ctx)
	if n := eventsOf(st, "probe"); n != 1 {
		t.Fatalf("событие о сбое DNS: %d", n)
	}
	if s := w.status(); s.Probe == nil || s.Probe.Failed != 1 || s.Probe.LastError == "" {
		t.Fatalf("статус: %+v", s.Probe)
	}
}

// Выключенная интеграция не опрашивает DNS.
func TestAghWorkerProbeStopsWithIntegration(t *testing.T) {
	_, url := newCollector(t)
	_, mtURL, _, _ := aghStands(t)
	w, st := newTestAghWorker(t, url, mtURL)
	r := probeStub(w, map[string]string{"example.com": "93.184.216.34"})
	st.SetAghProbe(true, "")
	ctx := context.Background()
	w.tick(ctx)
	st.SetAghSettings(false, url, "http://agh.test", "")
	w.tick(ctx)
	w.probeStep(ctx)
	if r.askedCount() != 0 {
		t.Fatalf("выключено - не спрашиваем: %d", r.askedCount())
	}
}
