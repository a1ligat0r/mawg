package agh

import (
	"bytes"
	"fmt"
	"mawg/internal/aghcfg"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Config - то, что mawg знает про коллектор и пишет в его конфиг.
type Config struct {
	SourceURL string // адрес AdGuard Home
	Auth      string // base64(логин:пароль) или пусто
	Port      int    // порт API коллектора (0 - по умолчанию)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

var tunable = regexp.MustCompile(`(?m)^(INTERVAL|TTL|SAVE_INTERVAL|MAX_ENTRIES)=['"]?([0-9]{1,6})['"]?\s*$`)

// RenderConfig собирает конфиг. Числовые настройки, которые пользователь мог
// поправить руками (INTERVAL, TTL, SAVE_INTERVAL), берутся из существующего
// файла - сохранение настроек в панели их не сбрасывает.
func RenderConfig(existing []byte, c Config) []byte {
	keep := map[string]string{}
	for _, m := range tunable.FindAllSubmatch(existing, -1) {
		keep[string(m[1])] = string(m[2])
	}
	num := func(k, def string) string {
		if v, ok := keep[k]; ok {
			return v
		}
		return def
	}
	port := c.Port
	if port == 0 {
		port = DefaultAPIPort
	}
	var b bytes.Buffer
	// Адрес AdGuard Home задаётся после установки: пока его нет, строки AGH_URL
	// нет и действует умолчание init-скрипта (127.0.0.1:3000), а не угаданный хост.
	if c.SourceURL != "" {
		fmt.Fprintf(&b, "AGH_URL=%s\n", shellQuote(c.SourceURL))
	}
	fmt.Fprintf(&b, "AGH_AUTH=%s\nAPI_PORT=%d\nINTERVAL=%s\nTTL=%s\n",
		shellQuote(c.Auth), port, num("INTERVAL", "45"), num("TTL", "86400"))
	for _, k := range []string{"SAVE_INTERVAL", "MAX_ENTRIES"} {
		if v, ok := keep[k]; ok {
			fmt.Fprintf(&b, "%s=%s\n", k, v)
		}
	}
	return b.Bytes()
}

// WriteConfig записывает конфиг атомарно (0600: внутри учётные данные AGH).
// changed=false - содержимое не изменилось и файл не тронут, рестарт службы не
// нужен.
func WriteConfig(p Paths, c Config) (changed bool, err error) {
	old, _ := os.ReadFile(p.Conf)
	body := RenderConfig(old, c)
	if bytes.Equal(old, body) {
		return false, nil
	}
	if err = os.MkdirAll(filepath.Dir(p.Conf), 0755); err != nil {
		return false, err
	}
	tmp := p.Conf + ".tmp"
	if err = os.WriteFile(tmp, body, 0600); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, p.Conf)
}

// DefaultAPIPort - порт локального API коллектора по умолчанию.
const DefaultAPIPort = aghcfg.DefaultAPIPort

var (
	// PortFromCollectorURL и ValidateAuth живут в aghcfg (без зависимостей: их
	// нужно и хранилищу настроек, а agh тянет platform -> store).
	PortFromCollectorURL = aghcfg.PortFromCollectorURL
	ValidateAuth         = aghcfg.ValidateAuth
)
