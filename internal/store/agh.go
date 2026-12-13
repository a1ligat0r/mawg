package store

import (
	"fmt"
	"path/filepath"
	"strings"

	"mawg/internal/agh"
)

// AghSettings - включён ли источник AdGuard Home, базовый адрес AGH (пусто,
// пока не задан) и base64("логин:пароль") для Basic-авторизации.
func (s *Store) AghSettings() (enabled bool, sourceURL, auth string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.root.Settings
	return v.AghEnabled, v.AghSourceURL, v.AghToken
}

// SetAghSettings сохраняет настройки источника. Адрес приводится к базовому
// (путь /control/querylog добавляет клиент); включить источник без адреса
// нельзя.
func (s *Store) SetAghSettings(enabled bool, sourceURL, auth string) error {
	sourceURL = strings.TrimSpace(sourceURL)
	if sourceURL != "" {
		n, err := agh.NormalizeURL(sourceURL)
		if err != nil {
			return err
		}
		sourceURL = n
	} else if enabled {
		return fmt.Errorf("укажите адрес AdGuard Home")
	}
	if len(sourceURL) > 512 || len(auth) > 512 {
		return fmt.Errorf("адрес или данные авторизации слишком длинные")
	}
	if err := agh.ValidateAuth(auth); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.root.Settings.AghEnabled = enabled
	s.root.Settings.AghSourceURL = sourceURL
	s.root.Settings.AghToken = auth
	return s.saveLocked(filepath.Join(s.base, "config.json"), s.root)
}
