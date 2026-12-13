package rotator

// Поллер AdGuard Home: раз в 30с mawg сам читает журнал запросов AGH
// (internal/agh), матчит имена локально против доменных правил групп,
// держит совпавшие адреса как managed subnet-правила (маркер agh) и
// дрейф-синкает их в MagiTrickle через каскад. Отдельного демона нет: ни
// установки, ни надзора, ни порта, ни файла состояния - таблица живёт в RAM,
// рестарт mawg пересобирает её одним проходом по журналу.
//
// Таблица источника - полный снимок, поэтому выученное каждый тик
// пересобирается с нуля в детерминированном порядке (самые давние первыми,
// потолок группы выталкивает давнее): набор не дёргается, пока не
// изменились сами DNS-данные.

import (
	"context"
	"net/netip"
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
	aghFirstPoll   = 5 * time.Second
	aghPollTimeout = 90 * time.Second
	aghMTTimeout   = 30 * time.Second
	// aghSyncMinInterval - фактические записи в MT не чаще: новые адреса
	// сыплются постоянно, а каждый PUT пересобирает цепочки группы в форке
	// (шум в iptables на ровном месте). Изменившееся состояние ждёт следующего
	// тика за окном; демонтаж окна не ждёт.
	aghSyncMinInterval = 2 * time.Minute
)

type aghWorker struct {
	store *store.Store
	mt    *magitrickle.Client
	casc  *cascade.Manager

	// kick просит немедленный опрос (после сохранения настроек)
	kick chan struct{}

	mu      sync.Mutex
	src     *agh.Source
	srcKey  string
	srcErr  string // адрес/пароль не прошли проверку
	learned *sniq.Learned
	lastErr string
	lastOK  time.Time
	failing bool
	enabled bool
	// teardownDone - демонтаж managed-правил после выключения сделан
	teardownDone bool
	// skippedSeen - regex-правила вне stdlib уже помечены в журнал
	skippedSeen map[string]bool
	// антиспам-окно записи: что последний раз ушло в MT и когда
	lastSynced map[string][]string
	lastSyncAt time.Time
	// now подменяется в тестах
	now func() time.Time
}

func newAghWorker(st *store.Store, mt *magitrickle.Client, casc *cascade.Manager) *aghWorker {
	enabled, _, _ := st.AghSettings()
	return &aghWorker{
		store:       st,
		mt:          mt,
		casc:        casc,
		kick:        make(chan struct{}, 1),
		learned:     sniq.NewLearned(),
		skippedSeen: map[string]bool{},
		enabled:     enabled,
		now:         time.Now,
	}
}

func (w *aghWorker) loop(ctx context.Context) {
	wait := aghFirstPoll
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-w.kick:
			t.Stop()
		case <-t.C:
		}
		w.tick(ctx)
		wait = aghInterval
	}
}

// Kick - опросить сейчас, не дожидаясь тика (не блокирует).
func (w *aghWorker) Kick() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// AghStatus - снимок для карточки «Система».
type AghStatus struct {
	Enabled   bool           `json:"enabled"`
	Healthy   bool           `json:"healthy"`
	LastError string         `json:"lastError,omitempty"`
	LastOK    string         `json:"lastOk,omitempty"`
	Groups    map[string]int `json:"groups"`
	Total     int            `json:"total"`
	Stats     *agh.Stats     `json:"stats,omitempty"`
}

func (w *aghWorker) status() AghStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := AghStatus{
		Enabled:   w.enabled,
		Healthy:   w.enabled && !w.failing && !w.lastOK.IsZero(),
		LastError: w.lastErr,
		Groups:    w.learned.Counts(),
		Total:     w.learned.Total(),
	}
	if !w.lastOK.IsZero() {
		st.LastOK = w.now().Sub(w.lastOK).Truncate(time.Second).String()
	}
	if w.src != nil {
		s := w.src.Stats()
		st.Stats = &s
	}
	return st
}

func (w *aghWorker) tick(ctx context.Context) {
	enabled, url, auth := w.store.AghSettings()
	key := url + "\x00" + auth
	w.mu.Lock()
	if key != w.srcKey {
		// адрес/пароль сменились - таблица, курсор и выученное недействительны
		w.srcKey, w.src, w.srcErr = key, nil, ""
		if url != "" {
			if src, err := agh.New(url, auth); err != nil {
				w.srcErr = err.Error()
			} else {
				w.src = src
			}
		}
		w.learned.Reset()
		w.lastErr, w.failing, w.lastOK = "", false, time.Time{}
	}
	if enabled != w.enabled {
		w.enabled = enabled
		w.teardownDone = false
	}
	src, srcErr := w.src, w.srcErr
	// выключена (или mawg перезапущен уже выключенным) - дотянуть демонтаж
	// managed-правил: флаг взводится только успешной зачисткой
	needTeardown := !enabled && !w.teardownDone
	if !enabled {
		w.lastErr = ""
	}
	w.mu.Unlock()
	if needTeardown {
		w.teardown()
	}
	if !enabled {
		return
	}
	if src == nil {
		msg := "адрес AdGuard Home не задан"
		if srcErr != "" {
			msg = srcErr
		}
		w.pollFailed(msg)
		return
	}

	pctx, cancel := context.WithTimeout(ctx, aghPollTimeout)
	err := src.Poll(pctx)
	cancel()
	if err != nil {
		w.pollFailed(err.Error())
		return
	}
	w.pollOK()
	w.match(ctx, src)
}

// pollFailed фиксирует сбой. Выученное и записанное в MT не трогаем: короткая
// недоступность AGH не должна сносить маршруты. В журнал событий - только
// смена состояния, а не каждый тик.
func (w *aghWorker) pollFailed(msg string) {
	w.mu.Lock()
	first := !w.failing || w.lastErr != msg
	w.failing = true
	w.lastErr = msg
	w.mu.Unlock()
	if first {
		w.store.LogEvent("agh", "poll", "опрос журнала AdGuard Home не удался: "+msg)
	}
}

func (w *aghWorker) pollOK() {
	w.mu.Lock()
	was := w.failing
	w.failing = false
	w.lastErr = ""
	w.lastOK = w.now()
	w.mu.Unlock()
	if was {
		w.store.LogEvent("agh", "poll", "опрос журнала AdGuard Home восстановлен")
	}
}

type aghTarget struct {
	id      string
	matcher *sniq.Matcher
	cover   []netip.Prefix // подсети, которые пользователь уже держит в этой группе
}

// covered - адрес уже накрыт подсетью пользователя в этой же группе: писать
// /32 рядом незачем.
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
func aghUserSubnets(g magitrickle.Group) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range g.Rules {
		if !r.Enable || r.Type != "subnet" || r.Name == cascade.AghRuleName || r.Name == cascade.SniqRuleName {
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

func (w *aghWorker) match(ctx context.Context, src *agh.Source) {
	mctx, cancel := context.WithTimeout(ctx, aghMTTimeout)
	groups, err := w.mt.GroupsWithRules(mctx)
	cancel()
	if err != nil {
		w.mu.Lock()
		w.lastErr = "MagiTrickle недоступен: " + err.Error()
		w.mu.Unlock()
		return
	}
	var targets []aghTarget
	for _, g := range groups {
		if cascade.AghSkipGroup(g.Name) {
			continue
		}
		m := sniq.BuildMatcher(g.Rules)
		if m.Empty() {
			w.noteSkipped(g.Name, m.Skipped)
			continue
		}
		targets = append(targets, aghTarget{id: g.ID, matcher: m, cover: aghUserSubnets(g)})
	}

	entries := src.Snapshot() // по возрастанию времени: потолок группы выталкивает давнее
	w.mu.Lock()
	w.learned.Reset()
	for _, e := range entries {
		for _, t := range targets {
			if t.matcher.Match(e.Name) && !t.covered(e.CIDR) {
				w.learned.Observe(t.id, e.CIDR, e.Name, e.LastSeen)
			}
		}
	}
	w.mu.Unlock()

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

// teardown - снять все managed-правила (выключение интеграции, старт mawg
// при выключенной интеграции). Сбой (MT лежит) молча повторяется следующим
// тиком: событие об успешной зачистке напишет сам синк, а неудача каждые 30с
// журнал бы просто заспамила.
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
