package agh

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderConfigKeepsTunables(t *testing.T) {
	old := []byte("AGH_URL='http://old:3000'\nAGH_AUTH=''\nAPI_PORT=9999\nINTERVAL=120\nTTL=3600\nSAVE_INTERVAL=0\nMAX_ENTRIES=1000\nEVIL=$(reboot)\n")
	got := string(RenderConfig(old, Config{SourceURL: "http://192.168.1.5:3000", Auth: "dXNlcjpwYXNz", Port: 8100}))
	for _, want := range []string{"AGH_URL='http://192.168.1.5:3000'", "AGH_AUTH='dXNlcjpwYXNz'", "API_PORT=8100", "INTERVAL=120", "TTL=3600", "SAVE_INTERVAL=0", "MAX_ENTRIES=1000"} {
		if !strings.Contains(got, want) {
			t.Errorf("нет %q в:\n%s", want, got)
		}
	}
	if strings.Contains(got, "EVIL") || strings.Contains(got, "9999") {
		t.Errorf("посторонние строки и старый порт не переносятся:\n%s", got)
	}
	fresh := string(RenderConfig(nil, Config{SourceURL: "http://x:3000"}))
	if !strings.Contains(fresh, "API_PORT=8097") || !strings.Contains(fresh, "INTERVAL=45") || !strings.Contains(fresh, "TTL=86400") || strings.Contains(fresh, "SAVE_INTERVAL") || strings.Contains(fresh, "MAX_ENTRIES") {
		t.Errorf("значения по умолчанию:\n%s", fresh)
	}
	// адрес AGH ещё не задан (установка до настроек): строки AGH_URL нет, действует умолчание демона
	noURL := string(RenderConfig(nil, Config{}))
	if strings.Contains(noURL, "AGH_URL") || !strings.Contains(noURL, "API_PORT=8097") {
		t.Errorf("без адреса AGH строки AGH_URL быть не должно:\n%s", noURL)
	}
	q := string(RenderConfig(nil, Config{SourceURL: "http://x:3000/it's"}))
	if !strings.Contains(q, `'http://x:3000/it'\''s'`) {
		t.Errorf("кавычка в адресе должна экранироваться:\n%s", q)
	}
}

func TestWriteConfigReportsChange(t *testing.T) {
	p := Paths{Conf: filepath.Join(t.TempDir(), "sub", "agh-for-mawg.conf")}
	c := Config{SourceURL: "http://192.168.1.5:3000", Auth: "dXNlcjpwYXNz"}
	changed, err := WriteConfig(p, c)
	if err != nil || !changed {
		t.Fatalf("первая запись: %v %v", changed, err)
	}
	st, _ := os.Stat(p.Conf)
	if st.Mode().Perm() != 0600 {
		t.Fatalf("права: %o", st.Mode().Perm())
	}
	changed, err = WriteConfig(p, c)
	if err != nil || changed {
		t.Fatalf("то же самое: changed=%v err=%v (перезапуск службы не нужен)", changed, err)
	}
	// ручная правка интервала переживает сохранение настроек
	b, _ := os.ReadFile(p.Conf)
	os.WriteFile(p.Conf, []byte(strings.Replace(string(b), "INTERVAL=45", "INTERVAL=90", 1)), 0600)
	if changed, _ = WriteConfig(p, c); changed {
		t.Fatal("ручной INTERVAL не должен считаться изменением")
	}
	if b, _ = os.ReadFile(p.Conf); !strings.Contains(string(b), "INTERVAL=90") {
		t.Fatal("INTERVAL=90 потерян")
	}
	c.SourceURL = "http://192.168.1.6:3000"
	if changed, _ = WriteConfig(p, c); !changed {
		t.Fatal("смена адреса - это изменение")
	}
}

func TestPortFromCollectorURL(t *testing.T) {
	ok := map[string]int{"http://127.0.0.1:8097": 8097, "http://127.0.0.1": 8097, "http://localhost:9000/": 9000, "http://127.0.0.1:1": 1}
	for in, want := range ok {
		if got, err := PortFromCollectorURL(in); err != nil || got != want {
			t.Errorf("%s -> %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "127.0.0.1:8097", "https://127.0.0.1:8097", "http://192.168.1.1:8097", "http://0.0.0.0:8097", "http://127.0.0.1:0", "http://127.0.0.1:70000", "http://127.0.0.1:x", "http://127.0.0.1:8097/api", "http://u:p@127.0.0.1:8097"} {
		if _, err := PortFromCollectorURL(in); err == nil {
			t.Errorf("%q должен отвергаться", in)
		}
	}
}

func TestAssetArchAndCandidates(t *testing.T) {
	cases := map[string]string{"amd64": "amd64", "386": "386", "armv7": "arm", "arm64": "arm64", "mipsle-softfloat": "mipsle", "mips-softfloat": "mips", "riscv64": "riscv64"}
	for in, want := range cases {
		if got := AssetArch(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	r := Release{Tag: "v1.2.3", Assets: []ReleaseAsset{{Name: "agh-for-mawg-1.2.3-linux-amd64.tar.gz"}, {Name: "agh-for-mawg-1.2.3-linux-mipsle.tar.gz"}}}
	if _, ok := r.Asset("amd64"); !ok {
		t.Fatal("release asset not found")
	}
	if a, ok := r.Asset("mipsle-softfloat"); !ok || !strings.HasSuffix(a.Name, "mipsle.tar.gz") {
		t.Fatalf("без soft-float сборки берём mipsle: %v %v", a, ok)
	}
	r.Assets = append(r.Assets, ReleaseAsset{Name: "agh-for-mawg-1.2.3-linux-mipsle-softfloat.tar.gz"})
	if a, _ := r.Asset("mipsle-softfloat"); !strings.HasSuffix(a.Name, "mipsle-softfloat.tar.gz") {
		t.Fatalf("soft-float сборка предпочтительнее: %v", a)
	}
}

func TestParseSumsAndUpdateAvailable(t *testing.T) {
	h1 := strings.Repeat("a", 64)
	h2 := strings.Repeat("B", 64)
	sums := ParseSums(h1 + "  agh-for-mawg-latest-linux-amd64.tar.gz\n" + h2 + " *agh-for-mawg-latest-linux-arm.tar.gz\nmusor\n")
	if sums["agh-for-mawg-latest-linux-amd64.tar.gz"] != h1 || sums["agh-for-mawg-latest-linux-arm.tar.gz"] != strings.ToLower(h2) || len(sums) != 2 {
		t.Fatalf("суммы: %v", sums)
	}
	dir := t.TempDir()
	p := Paths{Bin: filepath.Join(dir, "agh-for-mawg"), MarkerDir: filepath.Join(dir, "m")}
	os.WriteFile(p.Bin, []byte("x"), 0755)
	os.MkdirAll(p.MarkerDir, 0755)
	asset := ReleaseAsset{Name: "agh-for-mawg-latest-linux-amd64.tar.gz", SHA256: h1}
	// rolling-релиз: имя ассета то же, а сборка другая - обновление должно находиться по sha256
	os.WriteFile(filepath.Join(p.MarkerDir, marker), []byte(`{"tag":"agh-for-mawg-latest-linux-amd64.tar.gz","sha256":"`+strings.Repeat("c", 64)+`"}`), 0600)
	if !UpdateAvailable(p, asset) {
		t.Fatal("другая сборка под тем же именем - обновление доступно")
	}
	os.WriteFile(filepath.Join(p.MarkerDir, marker), []byte(`{"tag":"agh-for-mawg-latest-linux-amd64.tar.gz","sha256":"`+strings.ToUpper(h1)+`"}`), 0600)
	if UpdateAvailable(p, asset) {
		t.Fatal("та же сборка - обновления нет")
	}
	os.WriteFile(filepath.Join(p.MarkerDir, marker), []byte(`{"tag":"agh-for-mawg-latest-linux-amd64.tar.gz"}`), 0600)
	if !UpdateAvailable(p, asset) {
		t.Fatal("метка без sha256 (старая установка) считается устаревшей")
	}
	if UpdateAvailable(Paths{Bin: filepath.Join(dir, "nope")}, asset) {
		t.Fatal("не установлен - обновлять нечего")
	}
}

func archive(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range map[string]string{
		"agh-for-mawg":      strings.Repeat("#", 12000),
		"S99agh-for-mawg":   "#!/bin/sh\n",
		"agh-for-mawg.init": "#!/bin/sh\n",
	} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestInstallVerifiesChecksumAndWorksBeforeSettings(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Bin: filepath.Join(dir, "bin", "agh-for-mawg"), Conf: filepath.Join(dir, "etc", "agh-for-mawg.conf"),
		InitScript: filepath.Join(dir, "init", "S99"), MarkerDir: filepath.Join(dir, "marker"), OpenWrt: false}
	data := archive(t)
	run := func(string, ...string) ([]byte, error) { return []byte("test-version\n"), nil }
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])

	_, err := Install(context.Background(), InstallOptions{Paths: p, Archive: data, AghURL: "http://192.168.1.5:3000", Run: run,
		Asset: ReleaseAsset{Name: "x.tar.gz", SHA256: strings.Repeat("0", 64)}})
	if err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("неверная сумма: %v", err)
	}
	if _, e := os.Stat(p.Bin); e == nil {
		t.Fatal("при неверной сумме ничего не должно быть установлено")
	}
	res, err := Install(context.Background(), InstallOptions{Paths: p, Archive: data, AghURL: "http://192.168.1.5:3000", AghAuth: "dXNlcjpwYXNz", Port: 8100, Run: run,
		Asset: ReleaseAsset{Name: "x.tar.gz", SHA256: good}})
	if err != nil || res.SHA256 != good {
		t.Fatalf("установка: %+v %v", res, err)
	}
	conf, _ := os.ReadFile(p.Conf)
	if !strings.Contains(string(conf), "API_PORT=8100") || !strings.Contains(string(conf), "http://192.168.1.5:3000") {
		t.Fatalf("конфиг: %s", conf)
	}
	if m := ReadMarker(p); m.SHA256 != good || m.Version != "test-version" {
		t.Fatalf("метка: %+v", m)
	}
}

func TestPollErrorRU(t *testing.T) {
	if got := PollErrorRU("AdGuard Home rejected the login/password (HTTP 401)"); !strings.Contains(got, "логин/пароль") {
		t.Fatal(got)
	}
	if got := PollErrorRU("AdGuard Home answered HTTP 500"); !strings.HasSuffix(got, "HTTP 500") {
		t.Fatal(got)
	}
	if got := PollErrorRU("что-то своё"); got != "что-то своё" {
		t.Fatal(got)
	}
}

// Настройки карточки скрыты, пока коллектор не установлен, поэтому установка
// проходит без адреса AdGuard Home: он вводится после неё.
func TestInstallWithoutAGHAddress(t *testing.T) {
	dir := t.TempDir()
	p := Paths{Bin: filepath.Join(dir, "bin", "agh-for-mawg"), Conf: filepath.Join(dir, "etc", "agh-for-mawg.conf"),
		InitScript: filepath.Join(dir, "init", "S99"), MarkerDir: filepath.Join(dir, "marker")}
	run := func(string, ...string) ([]byte, error) { return []byte("v1\n"), nil }
	if _, err := Install(context.Background(), InstallOptions{Paths: p, Archive: archive(t), Run: run}); err != nil {
		t.Fatalf("установка без адреса AGH: %v", err)
	}
	conf, _ := os.ReadFile(p.Conf)
	if strings.Contains(string(conf), "AGH_URL") || !strings.Contains(string(conf), "API_PORT=8097") {
		t.Fatalf("конфиг без адреса AGH: %s", conf)
	}
}
