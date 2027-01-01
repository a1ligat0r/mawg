// Package aghcfg - проверки настроек интеграции AdGuard Home без зависимостей
// от остального mawg (их нужно и хранилищу настроек, и установщику).
package aghcfg

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// DefaultAPIPort - порт локального API коллектора по умолчанию.
const DefaultAPIPort = 8097

// PortFromCollectorURL проверяет адрес локального API коллектора и достаёт
// порт. Демон слушает только 127.0.0.1, поэтому другой хост не заработает.
func PortFromCollectorURL(raw string) (int, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return 0, fmt.Errorf("URL локального коллектора должен быть вида http://127.0.0.1:8097")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host, port = u.Host, strconv.Itoa(DefaultAPIPort)
	}
	if host != "127.0.0.1" && host != "localhost" {
		return 0, fmt.Errorf("коллектор слушает только 127.0.0.1: адрес %q недостижим", host)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("некорректный порт коллектора %q", port)
	}
	return n, nil
}

// ValidateAuth проверяет сохранённые учётные данные: пусто или base64("логин:пароль").
func ValidateAuth(auth string) error {
	if auth == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(auth)
	if err != nil || !strings.Contains(string(raw), ":") {
		return fmt.Errorf("данные авторизации AdGuard Home повреждены, введите логин и пароль заново")
	}
	return nil
}

// ValidateDNSServer проверяет адрес DNS-сервера для опроса доменов: пусто (авто) или
// host[:port] (порт по умолчанию 53; IPv6 в квадратных скобках). Возвращает host:port.
func ValidateDNSServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, " \t/\\?#@") {
		return "", fmt.Errorf("DNS-сервер задаётся как адрес[:порт], например 192.168.1.2 или 192.168.1.2:53")
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = strings.Trim(s, "[]"), "53"
	}
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("пустой адрес DNS-сервера")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("некорректный порт DNS-сервера %q", port)
	}
	return net.JoinHostPort(host, port), nil
}
