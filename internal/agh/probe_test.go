package agh

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"mawg/internal/aghcfg"
	"mawg/internal/magitrickle"
)

// udpDNS - минимальный DNS-сервер: имя -> "1.2.3.4,5.6.7.8", "cname:target" или NXDOMAIN.
// "drop" - не отвечать (таймаут). Запоминает все спрошенные имена.
type udpDNS struct {
	mu      sync.Mutex
	records map[string]string
	asked   []string
}

func encodeName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func rr(name []byte, typ uint16, data []byte) []byte {
	out := append([]byte{}, name...)
	out = binary.BigEndian.AppendUint16(out, typ)
	out = binary.BigEndian.AppendUint16(out, 1) // IN
	out = binary.BigEndian.AppendUint32(out, 60)
	out = binary.BigEndian.AppendUint16(out, uint16(len(data)))
	return append(out, data...)
}

func startDNS(t *testing.T, records map[string]string) (*udpDNS, string) {
	t.Helper()
	d := &udpDNS{records: records}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			var labels []string
			i := 12
			for i < len(q) && q[i] != 0 {
				l := int(q[i])
				labels = append(labels, string(q[i+1:i+1+l]))
				i += 1 + l
			}
			name := strings.ToLower(strings.Join(labels, "."))
			qend := i + 5 // 0 + type + class
			qtype := binary.BigEndian.Uint16(q[i+1:])
			d.mu.Lock()
			d.asked = append(d.asked, name)
			rec, ok := d.records[name]
			d.mu.Unlock()
			if rec == "drop" {
				continue
			}
			var answers [][]byte
			rcode := uint16(0)
			ptr := []byte{0xC0, 0x0C}
			switch {
			case !ok:
				rcode = 3 // NXDOMAIN
			case qtype != 1:
			case strings.HasPrefix(rec, "cname:"):
				target := strings.TrimPrefix(rec, "cname:")
				answers = append(answers, rr(ptr, 5, encodeName(target)))
				d.mu.Lock()
				ips := d.records[target]
				d.mu.Unlock()
				for _, ip := range strings.Split(ips, ",") {
					a4 := netip.MustParseAddr(ip).As4()
					answers = append(answers, rr(encodeName(target), 1, a4[:]))
				}
			default:
				for _, ip := range strings.Split(rec, ",") {
					a4 := netip.MustParseAddr(ip).As4()
					answers = append(answers, rr(ptr, 1, a4[:]))
				}
			}
			resp := append([]byte{}, q[:2]...)
			resp = binary.BigEndian.AppendUint16(resp, 0x8180|rcode)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(answers)))
			resp = append(resp, 0, 0, 0, 0)
			resp = append(resp, q[12:qend]...)
			for _, a := range answers {
				resp = append(resp, a...)
			}
			pc.WriteTo(resp, addr)
		}
	}()
	return d, pc.LocalAddr().String()
}

func TestDNSResolverAgainstUDPServer(t *testing.T) {
	d, addr := startDNS(t, map[string]string{
		"a.example.com":    "93.184.216.34,151.101.1.1",
		"www.example.net":  "cname:edge.example.org",
		"edge.example.org": "20.5.6.7",
		"lan.example.com":  "192.168.1.10,93.184.216.40",
		"slow.example.com": "drop",
	})
	r := NewDNSResolver(addr, 700*time.Millisecond)
	ctx := context.Background()
	got := func(name string) []string {
		ips, err := r.LookupA(ctx, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var out []string
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out
	}
	if g := got("a.example.com"); len(g) != 2 {
		t.Fatalf("несколько A: %v", g)
	}
	if g := got("www.example.net"); len(g) != 1 || g[0] != "20.5.6.7" {
		t.Fatalf("цепочка CNAME: %v", g)
	}
	if g := got("lan.example.com"); len(g) != 1 || g[0] != "93.184.216.40" {
		t.Fatalf("частные адреса отбрасываются: %v", g)
	}
	if g := got("nope.example.com"); len(g) != 0 {
		t.Fatalf("NXDOMAIN - это пустой ответ, а не сбой: %v", g)
	}
	start := time.Now()
	if _, err := r.LookupA(ctx, "slow.example.com"); err == nil {
		t.Fatal("молчащий сервер - сбой")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("таймаут не соблюдён: %v", time.Since(start))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range d.asked {
		if _, ok := d.records[n]; !ok && n != "nope.example.com" {
			t.Fatalf("спрошено постороннее имя (search-домен?): %q из %v", n, d.asked)
		}
	}
}

func TestProbeNames(t *testing.T) {
	names := ProbeNames([]magitrickle.Rule{
		rule("domain", "WWW.Example.com."), rule("namespace", "youtube.com"), rule("namespace", "YouTube.com"),
		rule("wildcard", "*.googlevideo.com"), rule("regex", "^a$"), rule("subnet", "10.0.0.0/8"),
		{Type: "namespace", Rule: "off.example", Enable: false},
		rule("domain", "localhost"), rule("domain", "1.2.3.4"), rule("domain", "bad name.com"), rule("domain", "-x.com"),
		rule("domain", "a..com"),
	}, []magitrickle.Rule{rule("domain", "xn--e1afmkfd.xn--p1ai")})
	want := "www.example.com,xn--e1afmkfd.xn--p1ai,youtube.com"
	if strings.Join(names, ",") != want {
		t.Fatalf("имена: %v", names)
	}
	var many []magitrickle.Rule
	for i := 0; i < ProbeMaxNames+10; i++ {
		many = append(many, rule("domain", "h"+strings.Repeat("x", 1)+itoa(i)+".example.com"))
	}
	if n := len(ProbeNames(many)); n != ProbeMaxNames {
		t.Fatalf("потолок списка: %d", n)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestDefaultDNSServerAndValidation(t *testing.T) {
	cases := map[string]string{
		"http://192.168.1.2:3000": "192.168.1.2:53", "http://adguard.lan:3000": "adguard.lan:53",
		"http://[fd00::2]:3000": "[fd00::2]:53", "": "", "не url": "",
	}
	for in, want := range cases {
		if got := DefaultDNSServer(in); got != want {
			t.Errorf("%q -> %q, ждали %q", in, got, want)
		}
	}
	ok := map[string]string{"": "", "192.168.1.2": "192.168.1.2:53", "192.168.1.2:5353": "192.168.1.2:5353", "[fd00::2]": "[fd00::2]:53", "dns.lan": "dns.lan:53"}
	for in, want := range ok {
		if got, err := aghcfg.ValidateDNSServer(in); err != nil || got != want {
			t.Errorf("%q -> %q, %v (ждали %q)", in, got, err, want)
		}
	}
	for _, in := range []string{"a b", "http://x:53", "host:0", "host:70000", "host:x", ":53"} {
		if _, err := aghcfg.ValidateDNSServer(in); err == nil {
			t.Errorf("%q должен отвергаться", in)
		}
	}
}

type fakeResolver struct {
	mu    sync.Mutex
	calls []string
	ips   map[string][]netip.Addr
	fail  map[string]bool
}

func (f *fakeResolver) LookupA(_ context.Context, n string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, n)
	if f.fail[n] {
		return nil, errors.New("таймаут")
	}
	return f.ips[n], nil
}

func (f *fakeResolver) reset() (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n = len(f.calls)
	f.calls = nil
	return
}

func TestProberSchedulingAgingAndRemoval(t *testing.T) {
	f := &fakeResolver{ips: map[string][]netip.Addr{
		"a.example.com": {netip.MustParseAddr("93.184.216.34")},
		"b.example.com": {netip.MustParseAddr("93.184.216.35"), netip.MustParseAddr("93.184.216.36")},
	}, fail: map[string]bool{"c.example.com": true}}
	p := NewProber()
	p.SetResolver(f)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	p.now = func() time.Time { return now }
	names := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	p.SetNames(names)
	ctx := context.Background()

	if n := p.Step(ctx, 2); n != 2 || f.reset() != 2 {
		t.Fatalf("пакет ограничен: %d", n)
	}
	if st := p.Stats(); st.Pending != 2 || st.Resolved != 2 || st.Addresses != 3 {
		t.Fatalf("после первого пакета: %+v", st)
	}
	p.Step(ctx, 10) // только ещё не пробованные
	if got := f.reset(); got != 2 {
		t.Fatalf("уже пробованные не повторяются раньше срока: %d", got)
	}
	st := p.Stats()
	if st.Names != 4 || st.Resolved != 2 || st.Failed != 1 || st.Pending != 0 || st.LastError == "" {
		t.Fatalf("stats: %+v", st)
	}

	// метка: момент пробы минус 12 ч
	es := p.Entries()
	if len(es) != 3 {
		t.Fatalf("записи: %+v", es)
	}
	for _, e := range es {
		if e.LastSeen != now.Add(-ProbeAge).Unix() || !strings.HasSuffix(e.CIDR, "/32") {
			t.Fatalf("метка/адрес: %+v", e)
		}
	}

	// сбой повторяется через 30 мин, удачные - через 6 ч
	now = now.Add(29 * time.Minute)
	if n := p.Step(ctx, 10); n != 0 {
		t.Fatalf("рано: %d", n)
	}
	now = now.Add(2 * time.Minute)
	p.Step(ctx, 10)
	if f.mu.Lock(); len(f.calls) != 1 || f.calls[0] != "c.example.com" {
		t.Fatalf("повторяется только сбойное имя: %v", f.calls)
	}
	f.calls = nil
	f.mu.Unlock()
	now = now.Add(6 * time.Hour)
	p.Step(ctx, 10)
	if got := f.reset(); got != 4 {
		t.Fatalf("через 6 ч пробуются все: %d", got)
	}

	// без новой пробы адрес живёт 12 ч (24 ч age-out минус 12 ч возраста метки)
	now = now.Add(11 * time.Hour)
	if len(p.Entries()) != 3 {
		t.Fatal("через 11 ч ещё живы")
	}
	now = now.Add(2 * time.Hour)
	if n := len(p.Entries()); n != 0 {
		t.Fatalf("через 13 ч без новой пробы адресов нет: %d", n)
	}

	// убранные из списка имена забываются
	p.SetNames([]string{"a.example.com"})
	if st := p.Stats(); st.Names != 1 || st.Resolved != 1 {
		t.Fatalf("после уменьшения списка: %+v", st)
	}
	p.SetNames(nil)
	if len(p.Entries()) != 0 {
		t.Fatal("пустой список - пусто")
	}
}

// Без резолвера проход ничего не делает.
func TestProberWithoutResolver(t *testing.T) {
	p := NewProber()
	p.SetNames([]string{"a.example.com"})
	if p.Step(context.Background(), 5) != 0 || len(p.Entries()) != 0 {
		t.Fatal("без резолвера ничего")
	}
}
