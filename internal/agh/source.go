// Package agh - встроенный источник DNS-ответов из журнала AdGuard Home.
//
// Раньше источник был отдельным C-демоном (agh-for-mawg): установка из
// релиза, надзор, порт, конфиг-файл, стейт на флешке. AdGuard Home отдаёт
// журнал обычным HTTP+JSON, поэтому mawg читает его сам: таблица «имя ->
// адрес» живёт только в RAM (как у sniq), на флешку ничего не пишется,
// рестарт mawg - один проход по журналу восстанавливает всё.
//
// Что берём: только A-вопросы с A-ответами. Что не берём: блокировки и
// подмены самого AGH (0.0.0.0, safe search, rewrite), служебные и LAN-адреса
// - по ним нельзя строить маршрут в туннель. Метка времени записи - всегда
// время из журнала, а не время опроса: от неё считаются TTL и age-out.
package agh

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTTL - сколько живёт пара «имя -> адрес» после последнего запроса
	// (совпадает с age-out выученного в mawg).
	DefaultTTL = 24 * time.Hour
	// DefaultCap - потолок таблицы. Переполнение вытесняет самые давние пары,
	// а не отбрасывает свежие.
	DefaultCap = 4096

	pageLimit      = 1000
	maxPages       = 8
	maxBody        = 32 << 20
	requestTimeout = 20 * time.Second
)

// Entry - строка таблицы для матчинга: имя, адрес /32 и время последнего
// запроса из журнала AGH (unix, секунды).
type Entry struct {
	Name     string
	CIDR     string
	LastSeen int64
}

// Stats - счётчики опроса для карточки «Система» (накопительные с запуска).
type Stats struct {
	PollAttempts    int64  `json:"pollAttempts"`
	PollOK          int64  `json:"pollOk"`
	LastPoll        int64  `json:"lastPoll,omitempty"`
	LastOK          int64  `json:"lastOk,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	Pages           int64  `json:"pages"`
	Entries         int64  `json:"entries"`
	AQuestions      int64  `json:"aQuestions"`
	AAnswers        int64  `json:"aAnswers"`
	Accepted        int64  `json:"accepted"`
	SkippedBlocked  int64  `json:"skippedBlocked"`
	SkippedReserved int64  `json:"skippedReserved"`
	SkippedStale    int64  `json:"skippedStale"`
	BadEntries      int64  `json:"badEntries"`
	Evicted         int64  `json:"evicted"`
	Names           int    `json:"names"`
	Addresses       int    `json:"addresses"`
}

type pair struct {
	name string
	ip   netip.Addr
}

// Source - один источник (один адрес AGH + учётные данные). Смена адреса или
// пароля - новый Source: таблица и курсор прежнего недействительны.
type Source struct {
	base string
	auth string
	hc   *http.Client

	// подменяются в тестах
	ttl      time.Duration
	capacity int
	now      func() time.Time

	mu     sync.Mutex
	table  map[pair]time.Time
	cursor time.Time
	stats  Stats
}

// NormalizeURL приводит введённый адрес к базовому: схема+хост (+ префикс
// пути за обратным прокси). Путь /control/querylog и query отбрасываются -
// их добавляет сам клиент.
func NormalizeURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("адрес AdGuard Home должен начинаться с http:// или https://, например http://192.168.1.2:3000")
	}
	if u.User != nil {
		return "", errors.New("логин и пароль вводятся отдельными полями, не в адресе")
	}
	p := strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/control/querylog")
	p = strings.TrimRight(p, "/")
	return u.Scheme + "://" + u.Host + p, nil
}

// ValidateAuth проверяет сохранённые учётные данные: пусто или base64("логин:пароль").
func ValidateAuth(auth string) error {
	if auth == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(auth)
	if err != nil || !strings.Contains(string(raw), ":") {
		return errors.New("данные авторизации AdGuard Home повреждены, введите логин и пароль заново")
	}
	return nil
}

// New создаёт источник. auth - base64("логин:пароль") или пусто.
func New(rawURL, auth string) (*Source, error) {
	base, err := NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	if err := ValidateAuth(auth); err != nil {
		return nil, err
	}
	return &Source{
		base:     base,
		auth:     auth,
		hc:       &http.Client{Timeout: requestTimeout},
		ttl:      DefaultTTL,
		capacity: DefaultCap,
		now:      time.Now,
		table:    map[pair]time.Time{},
	}, nil
}

// BaseURL - нормализованный адрес (для сравнения при смене настроек).
func (s *Source) BaseURL() string { return s.base }

// Stats - снимок счётчиков.
func (s *Source) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Snapshot - таблица по возрастанию времени последнего запроса (при равенстве
// - по имени и адресу): порядок детерминирован, потолок на группу в выученном
// всегда оставляет самые свежие адреса.
func (s *Source) Snapshot() []Entry {
	s.mu.Lock()
	out := make([]Entry, 0, len(s.table))
	for p, seen := range s.table {
		out = append(out, Entry{Name: p.name, CIDR: p.ip.String() + "/32", LastSeen: seen.Unix()})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.LastSeen != b.LastSeen {
			return a.LastSeen < b.LastSeen
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.CIDR < b.CIDR
	})
	return out
}

// Poll читает новые записи журнала. Первый опрос идёт назад по страницам до
// горизонта TTL, следующие - только до записей, уже виденных (курсор), так что
// пики трафика между опросами не теряются. Сбой оставляет таблицу как есть.
func (s *Source) Poll(ctx context.Context) error {
	s.mu.Lock()
	s.stats.PollAttempts++
	s.stats.LastPoll = s.now().Unix()
	cursor := s.cursor
	s.mu.Unlock()

	err := s.poll(ctx, cursor)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.stats.LastError = err.Error()
		return err
	}
	s.stats.PollOK++
	s.stats.LastOK = s.now().Unix()
	s.stats.LastError = ""
	return nil
}

func (s *Source) poll(ctx context.Context, cursor time.Time) error {
	now := s.now()
	horizon := now.Add(-s.ttl)
	newest := cursor
	olderThan := ""
	for page := 0; page < maxPages; page++ {
		pg, err := s.fetch(ctx, olderThan, horizon)
		if err != nil {
			return err
		}
		s.mu.Lock()
		s.stats.Pages++
		s.mu.Unlock()
		if pg.total == 0 {
			break
		}
		s.apply(pg.obs)
		if pg.newest.After(newest) {
			newest = pg.newest
		}
		// дошли до уже виденного или за горизонт TTL - дальше смысла нет
		if pg.oldest.IsZero() || pg.oldest.Before(horizon) || (!cursor.IsZero() && !pg.oldest.After(cursor)) {
			break
		}
		next := pg.oldestRaw
		if next == "" || next == olderThan {
			break
		}
		olderThan = next
	}
	s.mu.Lock()
	if newest.After(s.cursor) {
		s.cursor = newest
	}
	s.mu.Unlock()
	s.trim(now)
	return nil
}

type obs struct {
	name string
	ip   netip.Addr
	seen time.Time
}

type pageResult struct {
	obs       []obs
	total     int
	newest    time.Time
	oldest    time.Time
	oldestRaw string // значение для older_than следующей страницы
	oldestEnt string // сырое время самой давней записи страницы
}

type rawEntry struct {
	Time     string `json:"time"`
	Reason   string `json:"reason"`
	Question struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"question"`
	Answer []struct {
		Type  string          `json:"type"`
		Value json.RawMessage `json:"value"`
	} `json:"answer"`
}

func (s *Source) fetch(ctx context.Context, olderThan string, horizon time.Time) (*pageResult, error) {
	q := url.Values{"limit": {strconv.Itoa(pageLimit)}}
	if olderThan != "" {
		q.Set("older_than", olderThan)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+"/control/querylog?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("некорректный адрес AdGuard Home: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if s.auth != "" {
		req.Header.Set("Authorization", "Basic "+s.auth)
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return nil, classifyNetErr(err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("AdGuard Home отклонил логин/пароль (HTTP %d)", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("AdGuard Home ответил HTTP %d", resp.StatusCode)
	}
	return s.readPage(io.LimitReader(resp.Body, maxBody), horizon)
}

// readPage разбирает ответ потоком: страница в память целиком не
// складывается (на роутере 1000 записей AGH - до полутора мегабайт JSON).
func (s *Source) readPage(r io.Reader, horizon time.Time) (*pageResult, error) {
	bad := func(err error) (*pageResult, error) {
		return nil, fmt.Errorf("ответ AdGuard Home не похож на журнал запросов: %v", err)
	}
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return bad(errors.New("ожидался JSON-объект"))
	}
	res := &pageResult{}
	var st Stats // приращения счётчиков страницы
	hasData := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		key, _ := keyTok.(string)
		switch key {
		case "data":
			hasData = true
			tok, err := dec.Token()
			if err != nil {
				return bad(err)
			}
			if tok == nil { // "data": null - журнал пуст
				continue
			}
			if tok != json.Delim('[') {
				return bad(errors.New("поле data не массив"))
			}
			for dec.More() {
				var e rawEntry
				if err := dec.Decode(&e); err != nil {
					var ute *json.UnmarshalTypeError
					if errors.As(err, &ute) { // одна странная запись не ломает опрос
						st.BadEntries++
						res.total++
						continue
					}
					return bad(err)
				}
				res.total++
				s.entry(&e, horizon, res, &st)
			}
			if _, err := dec.Token(); err != nil {
				return bad(err)
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return bad(err)
			}
			if key == "oldest" {
				var v string
				if json.Unmarshal(skip, &v) == nil {
					res.oldestRaw = v
				}
			}
		}
	}
	if !hasData {
		return bad(errors.New("в ответе нет поля data"))
	}
	if res.oldestEnt != "" {
		// курсор следующей страницы - точное время самой давней записи этой
		// (поле oldest ответа - запасной вариант: его смысл зависит от версии AGH)
		res.oldestRaw = res.oldestEnt
	}
	s.mu.Lock()
	s.stats.Entries += int64(res.total)
	s.stats.AQuestions += st.AQuestions
	s.stats.AAnswers += st.AAnswers
	s.stats.SkippedBlocked += st.SkippedBlocked
	s.stats.SkippedReserved += st.SkippedReserved
	s.stats.SkippedStale += st.SkippedStale
	s.stats.BadEntries += st.BadEntries
	s.mu.Unlock()
	if res.total > 0 && res.oldest.IsZero() {
		return bad(errors.New("у записей нет разбираемого времени"))
	}
	return res, nil
}

func (s *Source) entry(e *rawEntry, horizon time.Time, res *pageResult, st *Stats) {
	seen, err := time.Parse(time.RFC3339Nano, e.Time)
	if err != nil {
		st.BadEntries++
		return
	}
	if res.oldest.IsZero() || seen.Before(res.oldest) {
		res.oldest = seen
		res.oldestEnt = e.Time
	}
	if seen.After(res.newest) {
		res.newest = seen
	}
	if !strings.EqualFold(e.Question.Type, "A") {
		return
	}
	st.AQuestions++
	if BlockedReason(e.Reason) {
		st.SkippedBlocked++
		return
	}
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e.Question.Name)), ".")
	if !validName(name) {
		st.BadEntries++
		return
	}
	for _, a := range e.Answer {
		if a.Type != "A" {
			continue
		}
		var v string
		if json.Unmarshal(a.Value, &v) != nil {
			continue
		}
		ip, perr := netip.ParseAddr(v)
		if perr != nil {
			continue
		}
		ip = ip.Unmap()
		st.AAnswers++
		if !Routable(ip) {
			st.SkippedReserved++
			continue
		}
		if seen.Before(horizon) {
			st.SkippedStale++
			continue
		}
		res.obs = append(res.obs, obs{name: name, ip: ip, seen: seen})
	}
}

func (s *Source) apply(list []obs) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range list {
		k := pair{o.name, o.ip}
		if old, ok := s.table[k]; !ok || o.seen.After(old) {
			s.table[k] = o.seen
		}
		s.stats.Accepted++
	}
}

// trim снимает пары старше TTL и вытесняет самые давние сверх потолка.
func (s *Source) trim(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := now.Add(-s.ttl)
	for k, seen := range s.table {
		if seen.Before(cut) {
			delete(s.table, k)
		}
	}
	if over := len(s.table) - s.capacity; over > 0 {
		type kv struct {
			k pair
			t time.Time
		}
		all := make([]kv, 0, len(s.table))
		for k, t := range s.table {
			all = append(all, kv{k, t})
		}
		sort.Slice(all, func(i, j int) bool {
			if !all[i].t.Equal(all[j].t) {
				return all[i].t.Before(all[j].t)
			}
			if all[i].k.name != all[j].k.name {
				return all[i].k.name < all[j].k.name
			}
			return all[i].k.ip.Less(all[j].k.ip)
		})
		for _, x := range all[:over] {
			delete(s.table, x.k)
		}
		s.stats.Evicted += int64(over)
	}
	names, addrs := map[string]struct{}{}, map[netip.Addr]struct{}{}
	for k := range s.table {
		names[k.name] = struct{}{}
		addrs[k.ip] = struct{}{}
	}
	s.stats.Names, s.stats.Addresses = len(names), len(addrs)
}

func classifyNetErr(err error) error {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return errors.New("AdGuard Home не отвечает (таймаут)")
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("не удалось связаться с AdGuard Home: %v", err)
}

// BlockedReason - записи, где AGH сам заблокировал или подменил ответ
// (Filtered*, Rewrite*): адрес в них не настоящий.
func BlockedReason(r string) bool {
	return strings.HasPrefix(r, "Filtered") || strings.HasPrefix(r, "Rewrite")
}

// Routable - можно ли строить маршрут в туннель по этому адресу: публичный
// unicast IPv4. Нулевые, loopback, link-local, multicast, класс E и частные
// сети (rewrite на LAN-сервисы) отбрасываются.
func Routable(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	return b[0] != 0 && b[0] < 240
}

func validName(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for i := 0; i < len(n); i++ {
		if c := n[i]; c <= ' ' || c == 0x7f {
			return false
		}
	}
	return true
}
