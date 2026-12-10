package store

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
)

// AghSettings returns the independent AdGuard Home collector connection.
func (s *Store) AghSettings() (bool, string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.root.Settings.WithDefaults()
	return v.AghEnabled, v.AghURL, v.AghToken
}

func (s *Store) SetAghSettings(enabled bool, rawURL, token string) error {
	rawURL = strings.TrimRight(strings.TrimSpace(rawURL), "/")
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("адрес коллектора должен быть локальным HTTP URL, например http://127.0.0.1:8097")
	}
	if len(rawURL) > 200 || len(token) > 128 {
		return fmt.Errorf("адрес или токен слишком длинный")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.root.Settings.AghEnabled = enabled
	s.root.Settings.AghURL = rawURL
	s.root.Settings.AghToken = token
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}
