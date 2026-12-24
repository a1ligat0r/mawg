package rotator

// Поллер AdGuard Home source: раз в 30с дамп таблицы «имя -> адрес» от
// локального коллектора agh-for-mawg, локальный матчинг против доменных
// правил групп и дрейф-синк managed subnet-правил через каскад. Здесь же
// надзор за демоном: healthz болен несколько тиков подряд при включённой
// интеграции - рестарт init-скриптом с бюджетом в час (как healMagitrickle).
//
// Выученное накапливается (правило sniq: адрес живёт сутки с последнего
// замечания, метка - время запроса из журнала AdGuard Home, она освежается с
// каждым новым запросом). Дамп коллектора - полный снимок его таблицы, но таблица
// коллектора ограничена (вытеснение, перезапуск), поэтому «коллектор забыл» не
// значит «снять»: так правила умирали бы раньше суток. Снимает только age-out,
// правило группы, которое перестало матчить имя, и подсеть пользователя,
// накрывшая адрес. Порядок строк дампа не влияет на результат: обработка по
// возрастанию времени, а адрес давнее всех в полной группе не принимается.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"mawg/internal/agh"
	"mawg/internal/cascade"
	"mawg/internal/magitrickle"
	"mawg/internal/sniq"
	"mawg/internal/store"
)

const (
	aghInterval    = 30 * time.Second
	aghSickTicks   = 3 // тиков подряд без healthz до рестарта надзора
	aghRestartCap  = 6 // рестартов за скользящий час
	aghRestartHour = time.Hour
	// aghSyncMinInterval - фактические записи в MT не чаще: новые адреса
	// сыплются постоянно, а каждый PUT пересобирает цепочки группы в форке
	// (шум в iptables на ровном месте). Изменившееся состояние ждёт следующего
	// тика за окном; демонтаж окна не ждёт.
	aghSyncMinInterval = 2 * time.Minute
	// опрос доменов: проход раз в минуту, не больше aghProbeBatch имён за проход
	// (нагрузка на AdGuard Home - десятки запросов в минуту при любом размере списка)
	aghProbeEvery   = time.Minute
	aghProbeFirst   = 45 * time.Second
	aghProbeBatch   = 20
	aghProbeTimeout = 3 * time.Second
)

type aghWorker struct {
	store *store.Store
	mt    *magitrickle.Client
	casc  *cascade.Manager

	// Restart/Stop/BinPresent подключает main (init-скрипт демона): без них
	// надзор выключен - поллер лишь отмечает болезнь в статусе
	Restart    func(ctx context.Context) error
	Stop       func(ctx context.Context) error
	BinPresent func() bool

	mu       sync.Mutex
	client   *sniq.Client
	learned  *sniq.Learned
	fails    int
	restarts []time.Time
	lastErr  string
	lastOK   time.Time
	enabled  bool
	// teardownDone - демонтаж managed-правил после выключения сделан
	teardownDone bool
	// disabledStopped - выключенную интеграцию демон уже остановлен (до
	// следующего включения не трогаем: пользователь мог запустить вручную)
	disabledStopped bool
	// filterCleared - у этого коллектора снят глобальный фильтр подсетей
	// (старые версии mawg заливали туда подсети всех групп)
	filterCleared bool
	// skippedSeen - regex-правила вне stdlib уже помечены в журнал
	skippedSeen map[string]bool
	// антиспам-окно записи: что последний раз ушло в MT и когда
	lastSynced map[string][]string
	lastSyncAt time.Time
	// kick просит опросить сейчас (после отправки фильтра доменов)
	kick chan struct{}
	// фильтр доменов демона: уровень контракта (apiKnown - уже спрашивали), последнее
	// отправленное/активное состояние для статуса и последняя ошибка (для журнала событий)
	apiLevel       int
	apiKnown       bool
	filterMode     string // "list" | "all" | "" (ещё не согласовано)
	filterPatterns int
	filterReason   string
	filterErr      string
	// опрос доменов (резолв имён из правил групп), выключен по умолчанию
	prober      *agh.Prober
	probeNames  []string // имена из правил групп (обновляет poll)
	probeServer string
	probeFailed bool                             // прошлый проход не разрешил ни одного имени из-за сбоя (для событий)
	newResolver func(server string) agh.Resolver // подменяется в тестах
	// seeded - выученное уже заполнено правилами agh из MagiTrickle (один раз за жизнь воркера)
	seeded bool
	// topWins - побеждает ли верхняя группа списка (форк MagiTrickle rev25+) или нижняя
	// (rev24 и апстрим); подменяется в тестах
	topWins func() bool
	// now подменяется в тестах
	now func() time.Time
}

func newAghWorker(st *store.Store, mt *magitrickle.Client, casc *cascade.Manager) *aghWorker {
	w := &aghWorker{
		store:       st,
		mt:          mt,
		casc:        casc,
		learned:     sniq.NewLearned(),
		kick:        make(chan struct{}, 1),
		prober:      agh.NewProber(),
		newResolver: func(server string) agh.Resolver { return agh.NewDNSResolver(server, aghProbeTimeout) },
		skippedSeen: map[string]bool{},
		now:         time.Now,
		topWins:     func() bool { return magitrickle.OrderPriorityActive != nil && magitrickle.OrderPriorityActive() },
	}
	enabled, url, _ := st.AghSettings()
	w.enabled = enabled
	w.client = sniq.New(url, "")
	return w
}

func (w *aghWorker) loop(ctx context.Context) {
	go w.probeLoop(ctx)
	t := time.NewTicker(aghInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.tick(ctx)
		case <-w.kick:
			w.tick(ctx)
		}
	}
}

// Kick - опросить сейчас, не дожидаясь тика (не блокирует).
func (w *aghWorker) Kick() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// Status - снимок для карточки «Система».
type AghStatus struct {
	Enabled         bool           `json:"enabled"`
	Healthy         bool           `json:"healthy"`
	LastError       string         `json:"lastError,omitempty"`
	LastOK          string         `json:"lastOk,omitempty"`
	Groups          map[string]int `json:"groups"`
	Total           int            `json:"total"`
	ManuallyStopped bool           `json:"manuallyStopped"`
	// фильтр доменов демона
	FilterMode     string `json:"filterMode,omitempty"` // list | all
	FilterPatterns int    `json:"filterPatterns,omitempty"`
	FilterReason   string `json:"filterReason,omitempty"` // почему «принимать всё»
	// опрос доменов (только когда включён)
	Probe       *agh.ProbeStats `json:"probe,omitempty"`
	ProbeServer string          `json:"probeServer,omitempty"`
}

func (w *aghWorker) status() AghStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := AghStatus{
		Enabled:         w.enabled,
		Healthy:         w.fails == 0 && !w.lastOK.IsZero(),
		LastError:       w.lastErr,
		Groups:          w.learned.Counts(),
		Total:           w.learned.Total(),
		ManuallyStopped: w.store.AghManualStop(),
		FilterMode:      w.filterMode,
		FilterPatterns:  w.filterPatterns,
		FilterReason:    w.filterReason,
	}
	if !w.lastOK.IsZero() {
		st.LastOK = w.now().Sub(w.lastOK).Truncate(time.Second).String()
	}
	if on, _ := w.store.AghProbe(); on {
		ps := w.prober.Stats()
		st.Probe, st.ProbeServer = &ps, w.probeServer
	}
	return st
}

func (w *aghWorker) installed() bool { return w.BinPresent != nil && w.BinPresent() }

func (w *aghWorker) tick(ctx context.Context) {
	enabled, url, _ := w.store.AghSettings()
	w.mu.Lock()
	if url != w.client.BaseURL {
		// адрес коллектора сменился - выученное недействительно
		w.client = sniq.New(url, "")
		w.filterCleared = false
		w.apiKnown, w.filterMode = false, ""
		w.learned.Reset()
	}
	if enabled != w.enabled {
		w.enabled = enabled
		w.teardownDone = false
		w.disabledStopped = false
	}
	client := w.client
	// выключена (или mawg перезапущен уже выключенным) - дотянуть демонтаж
	// managed-правил: флаг взводится только успешной зачисткой
	needTeardown := !enabled && !w.teardownDone
	w.mu.Unlock()
	if needTeardown {
		w.teardown()
	}

	if !w.installed() {
		// нечего опрашивать и не на что жаловаться: коллектор не ставили
		w.mu.Lock()
		w.fails, w.lastErr, w.lastOK = 0, "", time.Time{}
		w.mu.Unlock()
		return
	}
	if !enabled {
		w.stopWhenDisabled(ctx)
		w.mu.Lock()
		w.fails, w.lastErr = 0, ""
		w.mu.Unlock()
		return
	}

	if !client.Healthz(ctx) {
		w.mu.Lock()
		w.fails++
		fails := w.fails
		w.lastErr = "демон не отвечает"
		w.mu.Unlock()
		w.supervise(ctx, fails)
		return
	}
	w.mu.Lock()
	w.fails = 0
	w.lastErr = ""
	w.lastOK = w.now()
	w.mu.Unlock()
	w.poll(ctx)
}

// stopWhenDisabled: «выключено» значит не работает. Автозапуск роутера поднимает
// демон при загрузке независимо от mawg - его гасит этот шаг (один раз после
// выключения; если пользователь потом запустит вручную, не мешаем).
func (w *aghWorker) stopWhenDisabled(ctx context.Context) {
	w.mu.Lock()
	done := w.disabledStopped
	w.mu.Unlock()
	if done || w.Stop == nil {
		return
	}
	w.mu.Lock()
	w.disabledStopped = true
	client := w.client
	w.mu.Unlock()
	if !client.Healthz(ctx) {
		return // и так не работает
	}
	if err := w.Stop(ctx); err != nil {
		w.store.LogEvent("agh", "supervise", "остановить выключенный коллектор не удалось: "+err.Error())
		return
	}
	w.store.LogEvent("agh", "supervise", "интеграция выключена - коллектор остановлен")
}

// supervise restarts only unexpectedly failed daemons. A manual stop is
// sticky (it is stored, so it survives a mawg restart) until the user
// explicitly starts or restarts the collector.
func (w *aghWorker) supervise(ctx context.Context, fails int) {
	if fails < aghSickTicks {
		return
	}
	w.mu.Lock()
	blocked := !w.enabled
	w.mu.Unlock()
	if blocked || w.store.AghManualStop() {
		return
	}
	if w.Restart == nil || !w.installed() {
		return
	}
	w.mu.Lock()
	now := w.now()
	keep := w.restarts[:0]
	for _, t := range w.restarts {
		if now.Sub(t) < aghRestartHour {
			keep = append(keep, t)
		}
	}
	w.restarts = keep
	if len(w.restarts) >= aghRestartCap {
		w.mu.Unlock()
		return
	}
	w.restarts = append(w.restarts, now)
	w.mu.Unlock()
	if err := w.Restart(ctx); err != nil {
		w.store.LogEvent("agh", "supervise", "рестарт не удался: "+err.Error())
		return
	}
	w.store.LogEvent("agh", "supervise", "демон не отвечал, перезапущен надзором mawg")
}

// markManuallyStopped prevents the health supervisor from undoing a user stop.
func (w *aghWorker) markManuallyStopped() { _ = w.store.SetAghManualStop(true) }

// allowManualStart clears the manual-stop latch after an explicit successful start.
func (w *aghWorker) allowManualStart() {
	_ = w.store.SetAghManualStop(false)
	w.mu.Lock()
	w.fails = 0
	w.mu.Unlock()
}

type aghTarget struct {
	id      string
	rules   []magitrickle.Rule // для фильтра доменов демона
	matcher *sniq.Matcher
	cover   []netip.Prefix // подсети, которые пользователь уже держит в этой группе
}

// covered - адрес уже накрыт подсетью пользователя (своей группы или, при
// области "all", любой включённой): писать /32 рядом незачем. По умолчанию
// подсети других групп ничего не решают: у домена из верхней группы свой
// маршрут, и он не должен теряться из-за чужой подсети.
func (t aghTarget) covered(cidr string) bool {
	if len(t.cover) == 0 {
		return false
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return false
	}
	for _, c := range t.cover {
		if c.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// aghUserSubnets - включённые IPv4 subnet-правила группы, заведённые
// пользователем (managed-правила agh и sniq не в счёт).
func aghUserSubnets(g magitrickle.Group) []netip.Prefix { return aghCoverSubnets(g, false) }

// aghCoverSubnets - то же, но при withSniq в счёт идут и /32 от sniq: в режиме «все
// группы» адрес, который другая группа уже держит через sniq, не дублируется.
// Собственные правила agh не считаются никогда (иначе адрес накрывал бы сам себя).
func aghCoverSubnets(g magitrickle.Group, withSniq bool) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range g.Rules {
		if !r.Enable || r.Type != "subnet" || r.Name == cascade.AghRuleName || (r.Name == cascade.SniqRuleName && !withSniq) {
			continue
		}
		p, err := netip.ParsePrefix(r.Rule)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

func (w *aghWorker) poll(ctx context.Context) {
	w.mu.Lock()
	client, cleared := w.client, w.filterCleared
	w.mu.Unlock()

	groups, err := w.mt.GroupsWithRules(ctx)
	if err != nil {
		w.mu.Lock()
		w.lastErr = "MagiTrickle недоступен: " + err.Error()
		w.mu.Unlock()
		return
	}
	if !cleared {
		// Прежние версии mawg заливали в коллектор подсети всех групп: он
		// фильтровал глобально и не знал про порядок групп. Теперь покрытие
		// считается по группам здесь, а старый фильтр снимаем (один раз).
		// 404 - коллектор без этого эндпоинта, снимать нечего.
		if err := client.SetExcludedSubnets(ctx, nil); err == nil || strings.Contains(err.Error(), "HTTP 404") {
			w.mu.Lock()
			w.filterCleared = true
			w.mu.Unlock()
		}
	}
	dump, err := client.Dump(ctx, 0, 0)
	if err != nil {
		w.mu.Lock()
		w.lastErr = err.Error()
		w.mu.Unlock()
		return
	}
	// Чьи подсети пользователя накрывают адрес: "group" - группы, где сработал
	// домен; "all" - любой включённой группы (подсеть чужой группы тоже
	// считается «уже маршрутизируется»).
	scopeAll := w.store.AghCoverScope() == store.AghCoverAll
	var allCover []netip.Prefix
	if scopeAll {
		for _, g := range groups {
			if g.Enable && !cascade.AghSkipGroup(g.Name) {
				allCover = append(allCover, aghCoverSubnets(g, true)...)
			}
		}
	}
	var targets []aghTarget
	for _, g := range groups {
		if cascade.AghSkipGroup(g.Name) {
			continue
		}
		if scopeAll && !g.Enable {
			// выключенная группа (например, пул ушёл в фоллбек) не маршрутизирует: адрес,
			// отданный ей как «самой приоритетной», остался бы без маршрута
			continue
		}
		m := sniq.BuildMatcher(g.Rules)
		if m.Empty() {
			w.noteSkipped(g.Name, m.Skipped)
			continue
		}
		cover := aghUserSubnets(g)
		if allCover != nil {
			cover = append(append([]netip.Prefix(nil), cover...), allCover...)
		}
		targets = append(targets, aghTarget{id: g.ID, rules: g.Rules, matcher: m, cover: cover})
	}

	w.seedFromMagiTrickle(groups, targets)
	w.syncDomainFilter(ctx, client.BaseURL, targets)
	probed := w.probeEntries(targets)

	// самые давние первыми: Observe выталкивает самый давний, потолок группы
	// оставляет самые свежие, порядок строк дампа не влияет на результат
	entries := append(append([]sniq.DumpEntry(nil), dump.Entries...), probed...)
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.LastSeen != b.LastSeen {
			return a.LastSeen < b.LastSeen
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.CIDR < b.CIDR
	})
	// В режиме «все группы» адрес пишется ровно в одну группу - самую приоритетную из тех,
	// что его держат (на форке rev25+ побеждает верхняя, на rev24 и апстриме нижняя):
	// в остальных он никогда не сработает, это просто дубль правила.
	const worst = 1 << 30
	rank := map[string]int{}
	if scopeAll {
		top := w.topWins != nil && w.topWins()
		for i, t := range targets {
			if top {
				rank[t.id] = i
			} else {
				rank[t.id] = len(targets) - 1 - i
			}
		}
	}
	rankOf := func(id string) int {
		if r, ok := rank[id]; ok {
			return r
		}
		return worst
	}
	// победитель по уже выученному: адрес, который держит более приоритетная группа, не
	// нужно писать менее приоритетной (иначе сначала запишем дубль, а потом снимем)
	holder := map[string]string{}
	holdFrom := func(snap map[string][]string) {
		for gid, list := range snap {
			for _, c := range list {
				if cur, ok := holder[c]; !ok || rankOf(gid) < rankOf(cur) || (rankOf(gid) == rankOf(cur) && gid < cur) {
					holder[c] = gid
				}
			}
		}
	}
	if scopeAll {
		holdFrom(w.learned.Snapshot())
	}
	w.mu.Lock()
	for _, e := range entries {
		for _, t := range targets {
			if !t.matcher.Match(e.Name) || t.covered(e.CIDR) {
				continue
			}
			if scopeAll {
				if h, ok := holder[e.CIDR]; ok && h != t.id && rankOf(h) < rankOf(t.id) {
					continue // адрес уже у более приоритетной группы
				}
				holder[e.CIDR] = t.id
			}
			w.learned.ObserveStable(t.id, e.CIDR, e.Name, e.LastSeen)
		}
	}
	w.mu.Unlock()

	// итоговый победитель на адрес: остальные группы (прежний выученный дубль, смена режима,
	// смена порядка групп) его теряют
	winner := map[string]string{}
	if scopeAll {
		holder = map[string]string{}
		holdFrom(w.learned.Snapshot())
		winner = holder
	}

	// живёт, пока имя матчится правилами группы и адрес не накрыт подсетью пользователя
	byID := make(map[string]aghTarget, len(targets))
	for _, t := range targets {
		byID[t.id] = t
	}
	w.learned.Prune(func(group, cidr, name string) bool {
		t, ok := byID[group]
		if !ok || t.covered(cidr) {
			return false
		}
		// пустое имя - адрес подхвачен из записанного правила и ещё не встречался в журнале
		if name != "" && !t.matcher.Match(name) {
			return false
		}
		if scopeAll && winner[cidr] != group {
			return false // этот адрес ведёт более приоритетная группа
		}
		return true
	})
	w.learned.Expire()
	w.syncLearned(ctx, w.learned.Snapshot())
}

// syncLearned - окно антиспама: пишем только изменившееся и не чаще
// aghSyncMinInterval; разошедшееся состояние догонит следующий тик.
func (w *aghWorker) syncLearned(ctx context.Context, snap map[string][]string) {
	w.mu.Lock()
	if aghSnapEqual(snap, w.lastSynced) {
		w.mu.Unlock()
		return
	}
	if !w.lastSyncAt.IsZero() && w.now().Sub(w.lastSyncAt) < aghSyncMinInterval {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()
	if _, err := w.casc.SyncAghRules(ctx, snap); err != nil {
		return // следующий тик повторит: состояние всё ещё разошлось
	}
	w.mu.Lock()
	w.lastSynced = snap
	w.lastSyncAt = w.now()
	w.mu.Unlock()
}

// aghSnapEqual - сравнение сортированных снапшотов (Learned.Snapshot
// отдаёт сортированные списки, поэтому достаточно поэлементно).
func aghSnapEqual(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if va[i] != vb[i] {
				return false
			}
		}
	}
	return true
}

// noteSkipped - regex-правило синтаксисом .NET (regexp2 у форка), которое
// stdlib не взял: в выученном не участвует, пользователь должен знать.
func (w *aghWorker) noteSkipped(group string, skipped []string) {
	if len(skipped) == 0 {
		return
	}
	w.mu.Lock()
	var fresh []string
	for _, s := range skipped {
		if !w.skippedSeen[s] {
			w.skippedSeen[s] = true
			fresh = append(fresh, s)
		}
	}
	w.mu.Unlock()
	for _, s := range fresh {
		w.store.LogEvent("agh", "sync", "regex-правило вне stdlib Go, в выученном не участвует ("+group+"): "+s)
	}
}

// teardown - снять все managed-правила (выключение интеграции, удаление,
// старт mawg при выключенной интеграции). Сбой (MT лежит) молча
// повторяется следующим тиком: событие об успешной зачистке напишет сам
// синк, а неудача каждые 30с журнал бы просто заспамила.
func (w *aghWorker) teardown() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := w.casc.SyncAghRules(ctx, nil); err != nil {
		return
	}
	w.mu.Lock()
	w.teardownDone = true
	w.learned.Reset()
	w.lastSynced = nil
	w.mu.Unlock()
}

// seedFromMagiTrickle: после перезапуска mawg выученное пусто, а правила agh уже стоят в
// MagiTrickle. Без подхвата всё, что коллектор успел забыть (таблица ограничена), сняло бы
// первым же синком раньше суток. Подхваченным адресам ставится время «сейчас»: они живут
// сутки с перезапуска, а настоящий запрос из журнала даст имя. Лучше лишние сутки старого
// маршрута, чем потерянный. Один раз за жизнь воркера (смена адреса AdGuard Home
// выученное сбрасывает, подхватывать заново нельзя).
func (w *aghWorker) seedFromMagiTrickle(groups []magitrickle.Group, targets []aghTarget) {
	w.mu.Lock()
	done := w.seeded
	w.seeded = true
	w.mu.Unlock()
	if done {
		return
	}
	isTarget := map[string]bool{}
	for _, t := range targets {
		isTarget[t.id] = true
	}
	now := w.now().Unix()
	for _, g := range groups {
		if !isTarget[g.ID] {
			continue
		}
		for _, r := range g.Rules {
			if r.Name != cascade.AghRuleName || r.Type != "subnet" || !r.Enable {
				continue
			}
			if p, err := netip.ParsePrefix(r.Rule); err == nil && p.Addr().Is4() && p.Bits() == 32 {
				w.learned.ObserveStable(g.ID, r.Rule, "", now)
			}
		}
	}
}

// syncDomainFilter: демон должен хранить только пары, которые могут совпасть с правилами групп
// (иначе его таблица в 2048 пар делится с рекламой и CDN всей сети). Сравнивается ревизия
// фильтра у демона с нужной: расхождение (правило добавили или убрали, демон перезапущен без
// файла, настройку переключили) - отправка. Демон после этого сразу перечитывает окно журнала,
// чтобы добрать пары нового имени, поэтому mawg опрашивает его заново через пару секунд.
// Старый демон (api < 3) работает как раньше, без фильтра.
func (w *aghWorker) syncDomainFilter(ctx context.Context, base string, targets []aghTarget) {
	w.mu.Lock()
	known, api := w.apiKnown, w.apiLevel
	w.mu.Unlock()
	if !known || api < agh.FilterAPI { // старый демон проверяем каждый тик: его могли обновить
		ct, err := agh.FetchContract(ctx, base)
		if err != nil {
			return // повторим на следующем тике
		}
		w.mu.Lock()
		w.apiKnown, w.apiLevel = true, ct.API
		w.mu.Unlock()
		if ct.API < agh.FilterAPI {
			return
		}
	}

	var desired agh.DomainFilter
	if !w.store.AghDomainFilter() {
		desired = agh.AcceptAllFilter("выключен в настройках")
	} else {
		sets := make([][]magitrickle.Rule, 0, len(targets))
		for _, t := range targets {
			sets = append(sets, t.rules)
		}
		desired = agh.BuildDomainFilter(sets...)
	}
	st, err := agh.FetchStats(ctx, base)
	if err != nil {
		return
	}
	mode := "list"
	if desired.AcceptAll {
		mode = "all"
	}
	w.mu.Lock()
	w.filterMode, w.filterPatterns, w.filterReason = mode, desired.Patterns(), desired.Reason
	w.mu.Unlock()
	if st.DomainFilter.Rev == desired.Rev() {
		return
	}
	if err := agh.PushDomainFilter(ctx, base, desired); err != nil {
		if errors.Is(err, agh.ErrFilterUnsupported) {
			w.mu.Lock()
			w.apiLevel = 0 // у этого демона эндпоинта нет
			w.mu.Unlock()
			return
		}
		w.mu.Lock()
		first := w.filterErr != err.Error()
		w.filterErr = err.Error()
		w.mu.Unlock()
		if first {
			w.store.LogEvent("agh", "filter", "фильтр доменов не принят демоном: "+err.Error())
		}
		return
	}
	w.mu.Lock()
	w.filterErr = ""
	w.mu.Unlock()
	if desired.AcceptAll {
		w.store.LogEvent("agh", "filter", "демону отправлен режим «принимать всё»: "+desired.Reason)
	} else {
		w.store.LogEvent("agh", "filter", fmt.Sprintf("демону отправлен фильтр доменов: %d шаблонов", desired.Patterns()))
	}
	time.AfterFunc(3*time.Second, w.Kick) // демон перечитывает окно журнала сразу: забрать результат
}

// probeEntries запоминает имена для опроса (из правил групп) и отдаёт адреса прошлых проб
// в виде записей дампа. Выключенный опрос забывает результаты.
func (w *aghWorker) probeEntries(targets []aghTarget) []sniq.DumpEntry {
	on, _ := w.store.AghProbe()
	var names []string
	if on {
		sets := make([][]magitrickle.Rule, 0, len(targets))
		for _, t := range targets {
			sets = append(sets, t.rules)
		}
		names = agh.ProbeNames(sets...)
	}
	w.mu.Lock()
	w.probeNames = names
	w.mu.Unlock()
	w.prober.SetNames(names)
	if !on {
		return nil
	}
	var out []sniq.DumpEntry
	for _, e := range w.prober.Entries() {
		out = append(out, sniq.DumpEntry{Name: e.Name, CIDR: e.CIDR, LastSeen: e.LastSeen})
	}
	return out
}

func (w *aghWorker) probeLoop(ctx context.Context) {
	wait := aghProbeFirst
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		w.probeStep(ctx)
		wait = aghProbeEvery
	}
}

// probeStep - один проход опроса доменов. Сервер - настроенный или хост AdGuard Home,
// порт 53. Имена берутся из последнего опроса журнала (poll).
func (w *aghWorker) probeStep(ctx context.Context) {
	on, server := w.store.AghProbe()
	w.mu.Lock()
	enabled := w.enabled
	names := w.probeNames
	w.mu.Unlock()
	if !on || !enabled || len(names) == 0 {
		return
	}
	if server == "" {
		server = agh.DefaultDNSServer(w.store.AghSourceURL())
	}
	if server == "" {
		return
	}
	w.mu.Lock()
	changed := server != w.probeServer
	w.probeServer = server
	w.mu.Unlock()
	if changed {
		w.prober.SetResolver(w.newResolver(server))
	}
	pctx, cancel := context.WithTimeout(ctx, aghProbeEvery)
	defer cancel()
	n := w.prober.Step(pctx, aghProbeBatch)
	if n == 0 {
		return
	}
	// в журнал - только смена состояния «DNS не отвечает» <-> «отвечает»
	st := w.prober.Stats()
	allFailed := st.Failed > 0 && st.Resolved == 0
	w.mu.Lock()
	was := w.probeFailed
	w.probeFailed = allFailed
	w.mu.Unlock()
	switch {
	case allFailed && !was:
		w.store.LogEvent("agh", "probe", "опрос доменов: DNS-сервер "+server+" не отвечает ("+st.LastError+")")
	case !allFailed && was:
		w.store.LogEvent("agh", "probe", "опрос доменов снова работает")
	}
	w.Kick() // забрать новые адреса, не дожидаясь тика
}
