package store

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// AghSettings returns enabled, local collector API URL and AGH Basic auth payload.
func (s *Store) AghSettings() (bool, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.root.Settings.WithDefaults()
	return v.AghEnabled, v.AghURL, v.AghToken
}
func (s *Store) AghSourceURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.root.Settings.WithDefaults().AghSourceURL
}
func (s *Store) SetAghSettings(enabled bool, collectorURL, sourceURL, auth string) error {
	collectorURL = strings.TrimRight(strings.TrimSpace(collectorURL), "/")
	sourceURL = strings.TrimSpace(sourceURL)
	cu, e := url.Parse(collectorURL)
	if e != nil || cu.Scheme != "http" || cu.Host == "" || cu.User != nil || cu.Fragment != "" {
		return fmt.Errorf("URL локального коллектора должен быть HTTP, например http://127.0.0.1:8097")
	}
	su, e := url.Parse(sourceURL)
	if e != nil || su.Scheme != "http" || su.Host == "" || su.User != nil || su.Fragment != "" {
		return fmt.Errorf("URL AdGuard Home должен быть HTTP, например http://192.168.1.2:3000")
	}
	sourceURL = su.Scheme + "://" + su.Host
	if len(collectorURL) > 200 || len(sourceURL) > 512 || len(auth) > 512 {
		return fmt.Errorf("адрес или данные авторизации слишком длинные")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.root.Settings.AghEnabled = enabled
	s.root.Settings.AghURL = collectorURL
	s.root.Settings.AghSourceURL = sourceURL
	s.root.Settings.AghToken = auth
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}
