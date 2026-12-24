package agh

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"mawg/internal/magitrickle"
)

// Опрос доменов (режим B): mawg сам резолвит имена из правил групп через DNS AdGuard Home и
// подмешивает найденные адреса к выученному - даже если клиенты этих имён ещё не запрашивали
// или запрашивали давно, а окно журнала их уже не содержит.
//
// Резолвить можно только то, что можно перечислить: правила domain (точное имя) и корень
// правила namespace. Поддомены namespace, wildcard и regex перечислить нельзя - их по-прежнему
// даёт только журнал. Ответ для роутера может отличаться от ответа клиентам (CDN, раздельные
// upstream), поэтому опрос дополняет журнал, но не заменяет его.

const (
	// ProbeInterval - как часто пробуется одно имя (удачно).
	ProbeInterval = 6 * time.Hour
	// ProbeRetry - когда повторить имя, которое не удалось разрешить из-за сбоя.
	ProbeRetry = 30 * time.Minute
	// ProbeAge - на сколько метка адреса из опроса «старше» момента пробы: такой адрес живёт
	// 12 часов без новой пробы, уступает место реальным наблюдениям из журнала в полной
	// группе и не вытесняет их.
	ProbeAge = 12 * time.Hour
	// ProbeMaxNames - потолок списка имён.
	ProbeMaxNames = 5000
)

// learnedTTL - срок жизни выученного адреса без новых замечаний (age-out sniq.Learned).
const learnedTTL = 24 * time.Hour

// Entry - адрес из опроса в виде, пригодном для слияния с записями журнала.
type Entry struct {
	Name     string
	CIDR     string
	LastSeen int64
}

// Routable - можно ли строить маршрут в туннель по адресу: публичный unicast IPv4. Нулевые,
// loopback, link-local, multicast, класс E и частные сети (ответ, поддельный или локальный
// для роутера) отбрасываются.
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

// DefaultDNSServer - DNS-сервер по умолчанию: хост AdGuard Home, порт 53.
func DefaultDNSServer(sourceURL string) string {
	u, err := url.Parse(strings.TrimSpace(sourceURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), "53")
}

func validProbeName(n string) bool {
	if len(n) < 3 || len(n) > 253 || !strings.Contains(n, ".") {
		return false
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return false // IP-литерал, не имя
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// ProbeNames - имена для опроса из правил групп (только включённые правила): domain -> имя,
// namespace -> корень. Остальные типы перечислить нельзя. Список отсортирован, без повторов.
func ProbeNames(groups ...[]magitrickle.Rule) []string {
	seen := map[string]bool{}
	var out []string
	for _, rules := range groups {
		for _, r := range rules {
			if !r.Enable || (r.Type != "domain" && r.Type != "namespace") {
				continue
			}
			n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Rule)), ".")
			if !validProbeName(n) || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	if len(out) > ProbeMaxNames {
		out = out[:ProbeMaxNames]
	}
	return out
}

// Resolver - разрешение имени в IPv4-адреса.
type Resolver interface {
	LookupA(ctx context.Context, name string) ([]netip.Addr, error)
}

type dnsResolver struct {
	res     *net.Resolver
	timeout time.Duration
}

// NewDNSResolver - резолвер, который ходит только на заданный сервер host:port (по UDP, при
// усечении ответа по TCP): имена из resolv.conf роутера и его search-домены не используются.
func NewDNSResolver(server string, timeout time.Duration) Resolver {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	return &dnsResolver{timeout: timeout, res: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		},
	}}
}

func (r *dnsResolver) LookupA(ctx context.Context, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	// завершающая точка: имя абсолютное, search-домены не подставляются
	ips, err := r.res.LookupNetIP(ctx, "ip4", name+".")
	if err != nil {
		var de *net.DNSError
		if errorsAsDNS(err, &de) && de.IsNotFound {
			return nil, nil // NXDOMAIN / нет A-записей: это ответ, а не сбой
		}
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if ip = ip.Unmap(); Routable(ip) {
			out = append(out, ip)
		}
	}
	return out, nil
}

// ProbeResult - итог последней пробы имени.
type ProbeResult struct {
	IPs []netip.Addr
	At  time.Time
	Err string // сбой (таймаут, SERVFAIL): повторить раньше обычного
}

// ProbeStats - счётчики для статуса.
type ProbeStats struct {
	Names     int    `json:"names"`
	Resolved  int    `json:"resolved"`  // имён с хотя бы одним адресом
	Addresses int    `json:"addresses"` // адресов всего
	Failed    int    `json:"failed"`    // имён, чья последняя проба - сбой
	Pending   int    `json:"pending"`   // ещё не пробовались или пора повторить
	LastRun   int64  `json:"lastRun,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

// Prober ведёт таблицу результатов и выбирает, что пробовать в очередной проход.
type Prober struct {
	mu       sync.Mutex
	resolver Resolver
	now      func() time.Time
	// Concurrency - сколько имён резолвится одновременно (по умолчанию 4)
	Concurrency int
	names       []string
	results     map[string]ProbeResult
	lastRun     time.Time
	lastErr     string
}

func NewProber() *Prober {
	return &Prober{now: time.Now, Concurrency: 4, results: map[string]ProbeResult{}}
}

// SetResolver подменяет резолвер (смена сервера); результаты сохраняются.
func (p *Prober) SetResolver(r Resolver) {
	p.mu.Lock()
	p.resolver = r
	p.mu.Unlock()
}

// SetNames задаёт текущий список: результаты убранных имён забываются.
func (p *Prober) SetNames(names []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := make(map[string]bool, len(names))
	for _, n := range names {
		keep[n] = true
	}
	for n := range p.results {
		if !keep[n] {
			delete(p.results, n)
		}
	}
	p.names = append([]string(nil), names...)
}

func (p *Prober) due(n string, now time.Time) bool {
	r, ok := p.results[n]
	if !ok {
		return true
	}
	wait := ProbeInterval
	if r.Err != "" {
		wait = ProbeRetry
	}
	return now.Sub(r.At) >= wait
}

// Step пробует не больше batch имён, которым пора: сначала ни разу не пробованные, затем
// самые давние. Возвращает, сколько имён пробовалось.
func (p *Prober) Step(ctx context.Context, batch int) int {
	p.mu.Lock()
	res := p.resolver
	now := p.now()
	var due []string
	for _, n := range p.names {
		if p.due(n, now) {
			due = append(due, n)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		a, aok := p.results[due[i]]
		b, bok := p.results[due[j]]
		if aok != bok {
			return !aok // ни разу не пробованные первыми
		}
		return a.At.Before(b.At)
	})
	p.mu.Unlock()
	if res == nil || batch <= 0 || len(due) == 0 {
		return 0
	}
	if len(due) > batch {
		due = due[:batch]
	}
	conc := p.Concurrency
	if conc < 1 {
		conc = 1
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for _, n := range due {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(name string) {
			defer func() { <-sem; wg.Done() }()
			ips, err := res.LookupA(ctx, name)
			r := ProbeResult{IPs: ips, At: p.now()}
			if err != nil {
				r.Err = err.Error()
			}
			p.mu.Lock()
			if _, still := p.results[name]; still || p.hasName(name) {
				p.results[name] = r
			}
			if err != nil {
				p.lastErr = name + ": " + err.Error()
			}
			p.mu.Unlock()
		}(n)
	}
	wg.Wait()
	p.mu.Lock()
	p.lastRun = p.now()
	p.mu.Unlock()
	return len(due)
}

func (p *Prober) hasName(n string) bool {
	i := sort.SearchStrings(p.names, n)
	return i < len(p.names) && p.names[i] == n
}

// Entries - адреса из проб для слияния с записями журнала. Метка - момент пробы минус
// ProbeAge, поэтому адрес живёт 12 ч без новой пробы и не обгоняет реальные наблюдения.
func (p *Prober) Entries() []Entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	var out []Entry
	for _, n := range p.names {
		r, ok := p.results[n]
		if !ok || len(r.IPs) == 0 || now.Sub(r.At) >= learnedTTL-ProbeAge {
			continue // пробы нет, адресов нет или адрес уже старше срока жизни
		}
		for _, ip := range r.IPs {
			out = append(out, Entry{Name: n, CIDR: ip.String() + "/32", LastSeen: r.At.Add(-ProbeAge).Unix()})
		}
	}
	return out
}

func (p *Prober) Stats() ProbeStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	st := ProbeStats{Names: len(p.names), LastError: p.lastErr}
	if !p.lastRun.IsZero() {
		st.LastRun = p.lastRun.Unix()
	}
	for _, n := range p.names {
		r, ok := p.results[n]
		if !ok || p.due(n, now) {
			st.Pending++
		}
		if !ok {
			continue
		}
		if r.Err != "" {
			st.Failed++
		}
		if len(r.IPs) > 0 {
			st.Resolved++
			st.Addresses += len(r.IPs)
		}
	}
	return st
}
