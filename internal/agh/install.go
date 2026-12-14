package agh

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"mawg/internal/platform"
)

type Paths struct {
	Bin, Conf, ConfDir, InitScript, InitDisabled, PIDFile, StateFile, MarkerDir string
	OpenWrt                                                                     bool
}

func PathsFor(platform string) Paths {
	if platform == "keenetic" {
		return Paths{Bin: "/opt/bin/agh-for-mawg", Conf: "/opt/etc/agh-for-mawg.conf", ConfDir: "/opt/etc", InitScript: "/opt/etc/init.d/S99agh-for-mawg", InitDisabled: "/opt/etc/init.d/disabled.S99agh-for-mawg", PIDFile: "/opt/var/run/agh-for-mawg.pid", StateFile: "/opt/var/lib/agh-for-mawg/state.db", MarkerDir: "/opt/etc/agh-for-mawg-mawg"}
	}
	return Paths{Bin: "/usr/bin/agh-for-mawg", Conf: "/etc/agh-for-mawg.conf", ConfDir: "/etc", InitScript: "/etc/init.d/agh-for-mawg", PIDFile: "/var/run/agh-for-mawg.pid", StateFile: "/var/lib/agh-for-mawg/state.db", MarkerDir: "/etc/agh-for-mawg-mawg", OpenWrt: true}
}

const marker = ".installed-by-mawg"

func Installed(p Paths) bool { st, e := os.Stat(p.Bin); return e == nil && st.Mode().IsRegular() }
func ManagedByMawg(p Paths) bool {
	b, e := os.ReadFile(filepath.Join(p.MarkerDir, marker))
	return e == nil && len(b) > 0
}

type RunFn func(string, ...string) ([]byte, error)

var runCmd RunFn = func(bin string, args ...string) ([]byte, error) {
	out, err := platform.RunBoundedOutput(exec.Command(bin, args...), 20*time.Second)
	return []byte(out), err
}

type FetchFn func(context.Context, string, string) (int64, error)

var fetchTo FetchFn = func(ctx context.Context, u, d string) (int64, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", u, nil)
	if e != nil {
		return 0, e
	}
	resp, e := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("скачивание HTTP %d", resp.StatusCode)
	}
	f, e := os.Create(d)
	if e != nil {
		return 0, e
	}
	n, e := io.Copy(f, io.LimitReader(resp.Body, 64<<20))
	ce := f.Close()
	if e != nil {
		return n, e
	}
	return n, ce
}

type payload struct{ bin, keen, openwrt []byte }

func unpack(b []byte) (payload, error) {
	var p payload
	g, e := gzip.NewReader(bytes.NewReader(b))
	if e != nil {
		return p, e
	}
	defer g.Close()
	t := tar.NewReader(g)
	for {
		h, e := t.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return p, e
		}
		if h.Typeflag != tar.TypeReg || h.Size > 32<<20 {
			continue
		}
		n := filepath.Base(h.Name)
		var dst *[]byte
		switch n {
		case "agh-for-mawg":
			dst = &p.bin
		case "S99agh-for-mawg":
			dst = &p.keen
		case "agh-for-mawg.init":
			dst = &p.openwrt
		}
		if dst != nil {
			*dst, e = io.ReadAll(t)
			if e != nil {
				return p, e
			}
		}
	}
	if len(p.bin) == 0 {
		return p, fmt.Errorf("в архиве нет agh-for-mawg")
	}
	return p, nil
}

type InstallOptions struct {
	Paths
	Asset           ReleaseAsset
	Archive         []byte
	AghURL, AghAuth string
	// Port - порт локального API коллектора (0 - по умолчанию).
	Port  int
	Fetch FetchFn
	Run   RunFn
}
type InstallResult struct {
	Version string `json:"version"`
	Log     string `json:"log"`
	SHA256  string `json:"sha256"`
}

func (o InstallOptions) run(b string, a ...string) ([]byte, error) {
	if o.Run != nil {
		return o.Run(b, a...)
	}
	return runCmd(b, a...)
}
func Install(ctx context.Context, o InstallOptions) (InstallResult, error) {
	var res InstallResult
	if o.Bin == "" {
		return res, fmt.Errorf("путь установки не задан")
	}
	if o.AghURL == "" {
		// без адреса демон опрашивал бы случайный хост: ставим только настроенным
		return res, fmt.Errorf("сначала укажите адрес AdGuard Home в настройках")
	}
	data := o.Archive
	if len(data) == 0 {
		f := o.Fetch
		if f == nil {
			f = fetchTo
		}
		tmp, e := os.CreateTemp("", "agh-release-*.tar.gz")
		if e != nil {
			return res, e
		}
		name := tmp.Name()
		tmp.Close()
		defer os.Remove(name)
		n, e := f(ctx, o.Asset.URL, name)
		if e != nil {
			return res, e
		}
		if n < 10000 || n > 64<<20 {
			return res, fmt.Errorf("некорректный размер архива: %d", n)
		}
		data, e = os.ReadFile(name)
		if e != nil {
			return res, e
		}
	}
	sum := sha256.Sum256(data)
	res.SHA256 = hex.EncodeToString(sum[:])
	if o.Asset.SHA256 != "" && !strings.EqualFold(o.Asset.SHA256, res.SHA256) {
		return res, fmt.Errorf("контрольная сумма архива не совпала: ожидали %s, получили %s", o.Asset.SHA256, res.SHA256)
	}
	p, e := unpack(data)
	if e != nil {
		return res, e
	}
	if o.OpenWrt && len(p.openwrt) == 0 {
		return res, fmt.Errorf("в архиве нет OpenWrt init script")
	}
	if !o.OpenWrt && len(p.keen) == 0 {
		return res, fmt.Errorf("в архиве нет Keenetic init script")
	}
	tmp, e := os.MkdirTemp("", "agh-install-")
	if e != nil {
		return res, e
	}
	defer os.RemoveAll(tmp)
	test := filepath.Join(tmp, "agh-for-mawg")
	if e = os.WriteFile(test, p.bin, 0755); e != nil {
		return res, e
	}
	out, e := o.run(test, "-V")
	if e != nil {
		return res, fmt.Errorf("тест-запуск не удался: %v: %s", e, strings.TrimSpace(string(out)))
	}
	res.Version = strings.TrimSpace(string(out))
	if Installed(o.Paths) {
		_, _ = o.run(o.InitScript, "stop")
	}
	if e = os.MkdirAll(filepath.Dir(o.Bin), 0755); e != nil {
		return res, e
	}
	staged := o.Bin + ".mawg-new"
	if e = os.WriteFile(staged, p.bin, 0755); e != nil {
		return res, e
	}
	if e = os.Rename(staged, o.Bin); e != nil {
		return res, e
	}
	if o.OpenWrt {
		if len(p.openwrt) == 0 {
			return res, fmt.Errorf("в архиве нет OpenWrt init script")
		}
		if e = os.MkdirAll(filepath.Dir(o.InitScript), 0755); e != nil {
			return res, e
		}
		if e = os.WriteFile(o.InitScript, p.openwrt, 0755); e != nil {
			return res, e
		}
	} else {
		if len(p.keen) == 0 {
			return res, fmt.Errorf("в архиве нет Keenetic init script")
		}
		if e = os.MkdirAll(filepath.Dir(o.InitScript), 0755); e != nil {
			return res, e
		}
		if e = os.WriteFile(o.InitScript, p.keen, 0755); e != nil {
			return res, e
		}
	}
	if _, e = WriteConfig(o.Paths, Config{SourceURL: o.AghURL, Auth: o.AghAuth, Port: o.Port}); e != nil {
		return res, e
	}
	if o.OpenWrt {
		_, _ = o.run(o.InitScript, "enable")
	}
	if out, e = o.run(o.InitScript, "start"); e != nil {
		return res, fmt.Errorf("старт сервиса: %v: %s", e, strings.TrimSpace(string(out)))
	}
	if e = os.MkdirAll(o.MarkerDir, 0755); e != nil {
		return res, e
	}
	m, _ := json.Marshal(map[string]string{"version": res.Version, "tag": o.Asset.Name, "sha256": res.SHA256, "installed": time.Now().UTC().Format(time.RFC3339)})
	if e = os.WriteFile(filepath.Join(o.MarkerDir, marker), m, 0600); e != nil {
		return res, e
	}
	res.Log = "Установлен бинарь; конфигурация AGH сохранена; служба запущена."
	return res, nil
}
func Service(p Paths, action string, run RunFn) error {
	if run == nil {
		run = runCmd
	}
	_, e := run(p.InitScript, action)
	return e
}
func Uninstall(p Paths, run RunFn) error {
	if !ManagedByMawg(p) {
		return fmt.Errorf("коллектор установлен не панелью MAWG; удаление отменено")
	}
	if run == nil {
		run = runCmd
	}
	_, _ = run(p.InitScript, "stop")
	if p.OpenWrt {
		_, _ = run(p.InitScript, "disable")
	}
	for _, x := range []string{p.Bin, p.Bin + ".mawg-new", p.InitScript, p.InitDisabled, p.PIDFile, p.Conf, filepath.Join(p.MarkerDir, marker)} {
		if x != "" {
			_ = os.Remove(x)
		}
	}
	_ = os.Remove(p.MarkerDir)
	return nil
}

// Marker - содержимое метки установки панелью (версия, имя и sha256 архива).
type Marker struct {
	Version string `json:"version"`
	Tag     string `json:"tag"`
	SHA256  string `json:"sha256"`
}

func ReadMarker(p Paths) Marker {
	var m Marker
	if b, e := os.ReadFile(filepath.Join(p.MarkerDir, marker)); e == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// UpdateAvailable - в релизе другая сборка, чем установленная. Сравнивается
// sha256 архива: имя ассета у rolling-релиза «latest» не меняется никогда, по
// нему обновление не обнаружить. Метка без sha256 (установка старой версией
// панели) считается устаревшей.
func UpdateAvailable(p Paths, asset ReleaseAsset) bool {
	if !Installed(p) {
		return false
	}
	m := ReadMarker(p)
	if asset.SHA256 == "" {
		return m.Tag != asset.Name // сумм в релизе нет - как раньше, по имени
	}
	return !strings.EqualFold(m.SHA256, asset.SHA256)
}
