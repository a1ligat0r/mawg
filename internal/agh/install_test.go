package agh

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAGHConfig(t *testing.T) {
	p := Paths{Conf: filepath.Join(t.TempDir(), "agh-for-mawg.conf")}
	url := "http://192.168.1.5:3000/control/querylog?limit=1000"
	auth := "dXNlcjpwYXNz"
	if err := WriteAGHConfig(p, url, auth); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.Conf)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.Contains(text, "AGH_URL='"+url+"'") || !strings.Contains(text, "AGH_AUTH='"+auth+"'") {
		t.Fatalf("config content: %s", text)
	}
	st, err := os.Stat(p.Conf)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("config permissions: %o", st.Mode().Perm())
	}
}
func TestAssetArch(t *testing.T) {
	cases := map[string]string{"amd64": "amd64", "386": "386", "armv7": "arm", "arm64": "arm64", "mipsle-softfloat": "mipsle", "mips-softfloat": "mips", "riscv64": "riscv64"}
	for in, want := range cases {
		if got := AssetArch(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	r := Release{Tag: "v1.2.3", Assets: []ReleaseAsset{{Name: "agh-for-mawg-1.2.3-linux-amd64.tar.gz"}}}
	if _, ok := r.Asset("amd64"); !ok {
		t.Fatal("release asset not found")
	}
}
