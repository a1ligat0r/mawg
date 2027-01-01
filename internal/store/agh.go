package store

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"mawg/internal/aghcfg"
)

// AghSettings returns enabled, local collector API URL and AGH Basic auth payload.
func (s *Store) AghSettings() (bool, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.root.Settings.WithDefaults()
	return v.AghEnabled, v.AghURL, v.AghToken
}

// AghSourceURL - базовый адрес AdGuard Home; пусто, пока пользователь его не
// задал (угадывать хост нельзя: демон будет слать запросы по этому адресу).
func (s *Store) AghSourceURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.root.Settings.AghSourceURL
}

// AghManualStop - коллектор остановлен пользователем (переживает рестарт mawg).
func (s *Store) AghManualStop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.root.Settings.AghManualStop
}

func (s *Store) SetAghManualStop(v bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root.Settings.AghManualStop == v {
		return nil
	}
	s.root.Settings.AghManualStop = v
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}

// SetAghSettings проверяет и сохраняет настройки. Адрес локального API
// коллектора - только loopback (демон слушает 127.0.0.1); адрес AdGuard Home -
// http://хост:порт без пути (демон умеет только http). Адрес AGH может быть
// пуст, пока интеграция выключена: включить без адреса нельзя.
func (s *Store) SetAghSettings(enabled bool, collectorURL, sourceURL, auth string) error {
	collectorURL = strings.TrimRight(strings.TrimSpace(collectorURL), "/")
	if _, err := aghcfg.PortFromCollectorURL(collectorURL); err != nil {
		return err
	}
	sourceURL = strings.TrimSpace(sourceURL)
	if sourceURL != "" {
		su, e := url.Parse(sourceURL)
		if e != nil || su.Scheme != "http" || su.Host == "" || su.User != nil || su.Fragment != "" {
			return fmt.Errorf("URL AdGuard Home должен быть HTTP, например http://192.168.1.2:3000 (https коллектор не поддерживает)")
		}
		sourceURL = su.Scheme + "://" + su.Host
	} else if enabled {
		return fmt.Errorf("укажите адрес AdGuard Home")
	}
	if len(collectorURL) > 200 || len(sourceURL) > 512 || len(auth) > 512 {
		return fmt.Errorf("адрес или данные авторизации слишком длинные")
	}
	if err := aghcfg.ValidateAuth(auth); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.root.Settings.AghEnabled = enabled
	s.root.Settings.AghURL = collectorURL
	s.root.Settings.AghSourceURL = sourceURL
	s.root.Settings.AghToken = auth
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}

// Области учёта подсетей пользователя при записи выученных адресов.
const (
	AghCoverGroup = "group"
	AghCoverAll   = "all"
)

// AghCoverScope - "group" (по умолчанию) или "all".
func (s *Store) AghCoverScope() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root.Settings.AghCoverScope == AghCoverAll {
		return AghCoverAll
	}
	return AghCoverGroup
}

func (s *Store) SetAghCoverScope(scope string) error {
	if scope != AghCoverGroup && scope != AghCoverAll {
		return fmt.Errorf("область учёта подсетей: group или all")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := scope
	if v == AghCoverGroup {
		v = "" // значение по умолчанию не хранится
	}
	if s.root.Settings.AghCoverScope == v {
		return nil
	}
	s.root.Settings.AghCoverScope = v
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}

// AghDomainFilter - просить ли демон хранить только пары, которые могут совпасть с
// правилами групп (по умолчанию да).
func (s *Store) AghDomainFilter() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.root.Settings.AghNoDomainFilter
}

func (s *Store) SetAghDomainFilter(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root.Settings.AghNoDomainFilter == !on {
		return nil
	}
	s.root.Settings.AghNoDomainFilter = !on
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}

// AghProbe - включён ли опрос доменов и заданный пользователем DNS-сервер (пусто - авто).
func (s *Store) AghProbe() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.root.Settings.AghProbe, s.root.Settings.AghProbeDNS
}

// SetAghProbe сохраняет опрос доменов; dns проверяется и приводится к host:port.
func (s *Store) SetAghProbe(enabled bool, dns string) error {
	norm, err := aghcfg.ValidateDNSServer(dns)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.root.Settings.AghProbe == enabled && s.root.Settings.AghProbeDNS == norm {
		return nil
	}
	s.root.Settings.AghProbe, s.root.Settings.AghProbeDNS = enabled, norm
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}
