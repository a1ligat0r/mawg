package agh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"mawg/internal/magitrickle"
)

// FilterAPI - уровень контракта демона, с которого есть фильтр доменов.
const FilterAPI = 3

// minHasRun - самая короткая буквальная часть wildcard, с которой подстрока ещё что-то
// отсекает; короче - фильтр бесполезен, принимаем всё.
const minHasRun = 3

// DomainFilter - то, что mawg просит демон хранить: только пары, имена которых могут
// совпасть с правилами групп. Фильтр никогда не уже локального сопоставления
// (sniq.Matcher): иначе потерялись бы адреса, поэтому только три безопасных
// примитива. Regex выразить нельзя - тогда AcceptAll.
type DomainFilter struct {
	AcceptAll bool
	// Reason - почему фильтра нет (для статуса); пусто, если фильтр есть
	Reason string
	Exact  []string // имя равно (правило domain)
	Suffix []string // имя равно или оканчивается на ".<имя>" (правило namespace)
	Has    []string // имя содержит подстроку (надмножество для wildcard)
}

// Patterns - сколько шаблонов в фильтре.
func (f DomainFilter) Patterns() int { return len(f.Exact) + len(f.Suffix) + len(f.Has) }

// longestLiteralRun - самая длинная часть wildcard без метасимволов. В порте
// go-wildcard метасимволы - '*', '?' и '.' (точка матчит любой символ).
// Каждый буквальный символ шаблона в успешном совпадении стоит против такого же
// символа имени, а буквы одного куска - подряд, поэтому такая подстрока обязана
// встретиться в имени (свойство проверено перебором в тесте).
func longestLiteralRun(w string) string {
	best, cur := "", strings.Builder{}
	flush := func() {
		if cur.Len() > len(best) {
			best = cur.String()
		}
		cur.Reset()
	}
	for i := 0; i < len(w); i++ {
		switch w[i] {
		case '*', '?', '.':
			flush()
		default:
			cur.WriteByte(w[i])
		}
	}
	flush()
	return best
}

func validPatternValue(v string) bool {
	if v == "" || len(v) > 253 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] >= 0x7f {
			return false
		}
	}
	return true
}

func uniqSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// BuildDomainFilter собирает фильтр из правил групп (только включённые правила; subnet и
// неизвестные типы матчер не использует, фильтру они тоже не нужны).
func BuildDomainFilter(groups ...[]magitrickle.Rule) DomainFilter {
	var f DomainFilter
	accept := func(reason string) {
		if !f.AcceptAll {
			f.AcceptAll, f.Reason = true, reason
		}
	}
	for _, rules := range groups {
		for _, r := range rules {
			if !r.Enable {
				continue
			}
			v := strings.ToLower(strings.TrimSpace(r.Rule))
			if v == "" {
				continue
			}
			switch r.Type {
			case "domain":
				if validPatternValue(v) {
					f.Exact = append(f.Exact, strings.TrimRight(v, "."))
				} // имя с пробелами или управляющими символами из DNS не придёт
			case "namespace":
				if validPatternValue(v) {
					f.Suffix = append(f.Suffix, strings.TrimRight(v, "."))
				}
			case "wildcard":
				run := longestLiteralRun(v)
				if len(run) < minHasRun || !validPatternValue(run) {
					accept("wildcard без буквальной части (" + r.Rule + ")")
					continue
				}
				f.Has = append(f.Has, run)
			case "regex":
				// regex, который stdlib не компилирует, в mawg не совпадает ни с чем
				if _, err := regexp.Compile("(?i)" + v); err == nil {
					accept("regex-правило (" + r.Rule + ")")
				}
			}
		}
	}
	if f.AcceptAll {
		return DomainFilter{AcceptAll: true, Reason: f.Reason}
	}
	f.Exact, f.Suffix, f.Has = uniqSorted(f.Exact), uniqSorted(f.Suffix), uniqSorted(f.Has)
	return f
}

// AcceptAllFilter - фильтр «принимать всё» с причиной (настройка выключена и т.п.).
func AcceptAllFilter(reason string) DomainFilter {
	return DomainFilter{AcceptAll: true, Reason: reason}
}

// Body - текст для PUT /api/v1/domain-filter (формат описан в README демона).
func (f DomainFilter) Body() string {
	var b strings.Builder
	if f.AcceptAll {
		b.WriteString("accept-all\n")
	}
	for _, s := range f.Exact {
		b.WriteString("exact " + s + "\n")
	}
	for _, s := range f.Suffix {
		b.WriteString("suffix " + s + "\n")
	}
	for _, s := range f.Has {
		b.WriteString("has " + s + "\n")
	}
	return b.String()
}

// Rev - ревизия фильтра: функция только от его содержимого. Демон отдаёт её в /stats,
// по ней mawg видит, что у демона уже актуальный фильтр (в том числе после рестарта
// демона без файла).
func (f DomainFilter) Rev() string {
	sum := sha256.Sum256([]byte(f.Body()))
	return hex.EncodeToString(sum[:])[:16]
}

// Text - полный текст с ревизией.
func (f DomainFilter) Text() string { return "rev " + f.Rev() + "\n" + f.Body() }

// ErrFilterUnsupported - у демона нет эндпоинта фильтра (старая версия).
var ErrFilterUnsupported = fmt.Errorf("демон не поддерживает фильтр доменов (нужен api >= %d)", FilterAPI)

// PushDomainFilter отправляет фильтр демону. Сбой записи на стороне демона - ошибка;
// 404/405 - старый демон.
func PushDomainFilter(ctx context.Context, base string, f DomainFilter) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, strings.TrimRight(base, "/")+"/api/v1/domain-filter", bytes.NewBufferString(f.Text()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed:
		return ErrFilterUnsupported
	default:
		return fmt.Errorf("демон отклонил фильтр доменов: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
}
