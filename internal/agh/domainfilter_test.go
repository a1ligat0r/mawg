package agh

import (
	"context"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"mawg/internal/magitrickle"
	"mawg/internal/sniq"
)

func rule(typ, v string) magitrickle.Rule { return magitrickle.Rule{Type: typ, Rule: v, Enable: true} }

// accepts - то же, что делает демон (src/domains.c): три примитива над именем в нижнем регистре.
func accepts(f DomainFilter, name string) bool {
	if f.AcceptAll {
		return true
	}
	n := strings.ToLower(name)
	for _, e := range f.Exact {
		if n == e {
			return true
		}
	}
	for _, s := range f.Suffix {
		if n == s || strings.HasSuffix(n, "."+s) {
			return true
		}
	}
	for _, h := range f.Has {
		if strings.Contains(n, h) {
			return true
		}
	}
	return false
}

func TestBuildDomainFilterMapping(t *testing.T) {
	f := BuildDomainFilter([]magitrickle.Rule{
		rule("namespace", "Example.COM"), rule("namespace", "example.com"), rule("domain", "WWW.Exact.org"),
		rule("wildcard", "*.googlevideo.com"), rule("wildcard", "r?---sn-*.example.net"),
		{Type: "namespace", Rule: "off.example", Enable: false}, // выключено
		rule("subnet", "10.0.0.0/8"),                            // не имя
		rule("regex", `(?<=x)broken`),                           // stdlib не компилирует: в mawg не совпадает ни с чем
	}, []magitrickle.Rule{rule("namespace", "other.org")})
	if f.AcceptAll {
		t.Fatalf("regex вне stdlib не должен выключать фильтр: %+v", f)
	}
	if strings.Join(f.Suffix, ",") != "example.com,other.org" || strings.Join(f.Exact, ",") != "www.exact.org" {
		t.Fatalf("exact/suffix: %+v", f)
	}
	// wildcard -> самая длинная буквальная часть: "*.googlevideo.com" -> googlevideo,
	// "r?---sn-*.example.net" -> example (куски "r", "---sn-", "example", "net")
	if strings.Join(f.Has, ",") != "example,googlevideo" {
		t.Fatalf("has: %v", f.Has)
	}
	if f.Patterns() != 5 {
		t.Fatalf("patterns: %d", f.Patterns())
	}
}

func TestBuildDomainFilterAcceptAllCases(t *testing.T) {
	cases := map[string][]magitrickle.Rule{
		"regex":                    {rule("namespace", "a.example"), rule("regex", `^cdn\d+\.example\.com$`)},
		"wildcard без букв":        {rule("wildcard", "*.??")},
		"wildcard слишком коротко": {rule("wildcard", "a*b")},
	}
	for name, rules := range cases {
		f := BuildDomainFilter(rules)
		if !f.AcceptAll || f.Reason == "" || f.Patterns() != 0 || f.Body() != "accept-all\n" {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// нет правил-имён вообще: фильтр-список без шаблонов (демон принимает «ничего»), не accept-all
	if f := BuildDomainFilter([]magitrickle.Rule{rule("subnet", "10.0.0.0/8")}); f.AcceptAll || f.Patterns() != 0 {
		t.Fatalf("нечего ловить: %+v", f)
	}
}

func TestDomainFilterRevAndBodyAreCanonical(t *testing.T) {
	a := BuildDomainFilter([]magitrickle.Rule{rule("namespace", "b.example"), rule("namespace", "a.example"), rule("domain", "x.y")})
	b := BuildDomainFilter([]magitrickle.Rule{rule("domain", "X.Y"), rule("namespace", "A.example"), rule("namespace", "b.example"), rule("namespace", "b.example")})
	if a.Rev() != b.Rev() || a.Text() != b.Text() {
		t.Fatalf("порядок и регистр правил не должны менять ревизию:\n%s\n%s", a.Text(), b.Text())
	}
	c := BuildDomainFilter([]magitrickle.Rule{rule("namespace", "a.example")})
	if a.Rev() == c.Rev() || a.Rev() == AcceptAllFilter("x").Rev() {
		t.Fatal("разное содержимое - разная ревизия")
	}
	if !strings.HasPrefix(a.Text(), "rev "+a.Rev()+"\n") || len(a.Rev()) != 16 {
		t.Fatalf("текст: %q", a.Text())
	}
}

// Главное свойство безопасности: всё, что сопоставляет mawg, фильтр пропускает.
// Wildcard: подстрока - надмножество (перебор шаблонов и имён).
func TestWildcardLiteralRunIsSound(t *testing.T) {
	patAlpha := []byte("abc.?*")
	nameAlpha := []byte("abc.")
	var pats, names []string
	gen := func(alpha []byte, max int) []string {
		out := []string{""}
		prev := []string{""}
		for l := 1; l <= max; l++ {
			var next []string
			for _, p := range prev {
				for _, c := range alpha {
					next = append(next, p+string(c))
				}
			}
			out = append(out, next...)
			prev = next
		}
		return out
	}
	pats = gen(patAlpha, 5)
	names = gen(nameAlpha, 6)
	checked := 0
	for _, p := range pats {
		run := longestLiteralRun(p)
		if run == "" {
			continue
		}
		m := sniq.BuildMatcher([]magitrickle.Rule{rule("wildcard", p)})
		for _, n := range names {
			if m.Match(n) {
				if !strings.Contains(n, run) {
					t.Fatalf("wildcard %q совпал с %q, а буквальной части %q в имени нет", p, n, run)
				}
				checked++
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("перебор вырожден: совпадений %d", checked)
	}
	// длиннее: случайно
	rng := rand.New(rand.NewSource(1))
	pa, na := []byte("abcd.?*"), []byte("abcd.")
	for i := 0; i < 600000; i++ {
		p := make([]byte, 1+rng.Intn(10))
		for j := range p {
			p[j] = pa[rng.Intn(len(pa))]
		}
		n := make([]byte, rng.Intn(15))
		for j := range n {
			n[j] = na[rng.Intn(len(na))]
		}
		run := longestLiteralRun(string(p))
		if run == "" || !sniq.BuildMatcher([]magitrickle.Rule{rule("wildcard", string(p))}).Match(string(n)) {
			continue
		}
		if !strings.Contains(string(n), run) {
			t.Fatalf("wildcard %q совпал с %q, а буквальной части %q в имени нет", p, n, run)
		}
	}
}

// Целиком: случайные наборы правил (domain, namespace, wildcard) и имена, в том числе
// «около» правил - всё, что матчит sniq.Matcher, пропускает и фильтр.
func TestFilterIsSupersetOfMatcher(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	labels := []string{"example", "com", "org", "cdn", "r1", "googlevideo", "youtube", "sn-abc", "a", "www", "x-y", "net"}
	pick := func(n int) string {
		parts := make([]string, 1+rng.Intn(n))
		for i := range parts {
			parts[i] = labels[rng.Intn(len(labels))]
		}
		return strings.Join(parts, ".")
	}
	ruleSet := func() []magitrickle.Rule {
		var rs []magitrickle.Rule
		for i := 0; i < 1+rng.Intn(5); i++ {
			switch rng.Intn(3) {
			case 0:
				rs = append(rs, rule("domain", pick(3)))
			case 1:
				rs = append(rs, rule("namespace", pick(2)))
			default:
				w := pick(3)
				switch rng.Intn(4) {
				case 0:
					w = "*." + w
				case 1:
					w = strings.Replace(w, "r1", "r?", 1) + ".*"
				case 2:
					w = "*" + w + "*"
				}
				rs = append(rs, rule("wildcard", w))
			}
		}
		return rs
	}
	matched := 0
	for i := 0; i < 3000; i++ {
		rs := ruleSet()
		m := sniq.BuildMatcher(rs)
		f := BuildDomainFilter(rs)
		for j := 0; j < 200; j++ {
			n := pick(5)
			if rng.Intn(3) == 0 {
				n = strings.ToUpper(n[:1]) + n[1:] // регистр
			}
			if m.Match(n) {
				matched++
				if !accepts(f, n) {
					t.Fatalf("фильтр потерял имя %q, которое матчит правила %+v\nфильтр: %+v", n, rs, f)
				}
			}
		}
	}
	if matched < 20000 {
		t.Fatalf("тест вырожден: совпадений %d", matched)
	}
}

func TestPushDomainFilter(t *testing.T) {
	var gotBody, gotType string
	code := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/domain-filter" || r.Method != http.MethodPut {
			http.NotFound(w, r)
			return
		}
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		gotBody, gotType = b.String(), r.Header.Get("Content-Type")
		if code != http.StatusOK {
			w.WriteHeader(code)
			w.Write([]byte("invalid domain filter"))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	f := BuildDomainFilter([]magitrickle.Rule{rule("namespace", "example.com")})
	if err := PushDomainFilter(context.Background(), srv.URL, f); err != nil {
		t.Fatal(err)
	}
	if gotBody != f.Text() || gotType != "text/plain" || !strings.Contains(gotBody, "suffix example.com\n") {
		t.Fatalf("тело: %q (%s)", gotBody, gotType)
	}
	code = http.StatusBadRequest
	if err := PushDomainFilter(context.Background(), srv.URL, f); err == nil || !strings.Contains(err.Error(), "HTTP 400") {
		t.Fatalf("400: %v", err)
	}
	if err := PushDomainFilter(context.Background(), srv.URL+"/nope", f); err != ErrFilterUnsupported {
		t.Fatalf("404 - старый демон: %v", err)
	}
}
