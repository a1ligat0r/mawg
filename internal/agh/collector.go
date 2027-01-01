package agh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// ContractAPI - уровень контракта коллектора, который знает этот mawg:
// 2 = exclude-subnets, счётчики диагностики в /stats, точный маршрут /dump.
const ContractAPI = 2

// CollectorStats - /api/v1/stats коллектора agh-for-mawg.
type CollectorStats struct {
	Version         string `json:"version"`
	Observations    int64  `json:"observations"`
	PollAttempts    int64  `json:"poll_attempts"`
	PollOK          int64  `json:"poll_ok"`
	PollEntries     int64  `json:"poll_entries"`
	AQuestions      int64  `json:"a_questions"`
	AAnswers        int64  `json:"a_answers"`
	Accepted        int64  `json:"accepted_observations"`
	SkippedBlocked  int64  `json:"skipped_blocked"`
	SkippedReserved int64  `json:"skipped_reserved"`
	SkippedStale    int64  `json:"skipped_stale"`
	BadEntries      int64  `json:"bad_entries"`
	LastPoll        int64  `json:"last_poll"`
	PollError       string `json:"poll_error"`
	SkippedFiltered int64  `json:"skipped_filtered"`
	DomainFilter    struct {
		Mode     string `json:"mode"` // all | list
		Patterns int64  `json:"patterns"`
		Rev      string `json:"rev"`
	} `json:"domain_filter"`
	Table struct {
		Names     int64 `json:"names"`
		Addresses int64 `json:"addresses"`
		Memory    int64 `json:"memory"`
	} `json:"table"`
}

// Contract - /api/v1/version коллектора. API=0 - старый коллектор без поля api.
type Contract struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	API     int    `json:"api"`
}

var collectorHTTP = &http.Client{Timeout: 4 * time.Second}

func fetchJSON(ctx context.Context, base, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+path, nil)
	if err != nil {
		return err
	}
	resp, err := collectorHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
		return fmt.Errorf("коллектор: %s: HTTP %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func FetchStats(ctx context.Context, base string) (*CollectorStats, error) {
	var out CollectorStats
	if err := fetchJSON(ctx, base, "/api/v1/stats", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func FetchContract(ctx context.Context, base string) (Contract, error) {
	var out Contract
	err := fetchJSON(ctx, base, "/api/v1/version", &out)
	return out, err
}

// pollErrorRU переводит сообщения коллектора (он пишет по-английски) для панели.
func PollErrorRU(msg string) string {
	pairs := []struct{ en, ru string }{
		{"cannot connect to AdGuard Home", "Не удалось подключиться к AdGuard Home: проверьте адрес и порт"},
		{"unsupported AdGuard Home URL", "Коллектор поддерживает только адрес вида http://… (https не поддерживается)"},
		{"did not answer in time", "AdGuard Home не ответил вовремя или соединение оборвалось"},
		{"rejected the login/password", "AdGuard Home отклонил логин/пароль"},
		{"answered HTTP", "AdGuard Home ответил ошибкой HTTP"},
		{"not an AdGuard Home query log", "Ответ не похож на журнал запросов AdGuard Home (проверьте адрес)"},
		{"larger than", "Ответ журнала AdGuard Home слишком большой"},
		{"JSON parse failed", "Не удалось разобрать ответ журнала AdGuard Home"},
	}
	for _, p := range pairs {
		if strings.Contains(msg, p.en) {
			if strings.Contains(msg, "HTTP ") && p.en == "answered HTTP" {
				return p.ru + msg[strings.LastIndex(msg, " HTTP ")+5:]
			}
			return p.ru
		}
	}
	return msg
}

func errorsAsDNS(err error, target **net.DNSError) bool { return errors.As(err, target) }
