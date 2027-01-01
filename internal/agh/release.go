package agh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"mawg/internal/singbox"
)

const Repo = "a1ligat0r/agh-for-MAWG"

type ReleaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
	// SHA256 - из sha256sum.txt релиза (пусто, если файла сумм нет).
	SHA256 string `json:"sha256,omitempty"`
}

type Release struct {
	Tag    string         `json:"tag_name"`
	Assets []ReleaseAsset `json:"assets"`
	// Sums - имя архива -> sha256 из sha256sum.txt (best effort).
	Sums map[string]string `json:"-"`
}

// AssetCandidates - архитектуры архива в порядке предпочтения. Для mips/mipsle
// сначала soft-float сборка (если релиз её публикует): роутеры без FPU
// (MT7620/MT7628) не исполняют hard-float бинарь.
func AssetCandidates(a string) []string {
	switch a {
	case "mipsle-softfloat":
		return []string{"mipsle-softfloat", "mipsle"}
	case "mips-softfloat":
		return []string{"mips-softfloat", "mips"}
	case "arm64":
		return []string{"arm64"}
	case "armv7":
		return []string{"arm"}
	case "386":
		return []string{"386"}
	case "amd64":
		return []string{"amd64"}
	case "riscv64":
		return []string{"riscv64"}
	}
	return nil
}

// AssetArch - основная (последняя по предпочтению) архитектура архива для
// отображения; пусто - платформа не поддерживается.
func AssetArch(a string) string {
	c := AssetCandidates(a)
	if len(c) == 0 {
		return ""
	}
	return c[len(c)-1]
}

func (r Release) Asset(a string) (ReleaseAsset, bool) {
	ver := strings.TrimPrefix(r.Tag, "v")
	for _, arch := range AssetCandidates(a) {
		for _, x := range r.Assets {
			if x.Name == "agh-for-mawg-"+ver+"-linux-"+arch+".tar.gz" || x.Name == "agh-for-mawg-"+r.Tag+"-linux-"+arch+".tar.gz" {
				x.SHA256 = r.Sums[x.Name]
				return x, true
			}
		}
	}
	return ReleaseAsset{}, false
}

func DetectArch() (string, string, error) { return singbox.DetectLxArch() }

// ParseSums разбирает sha256sum.txt ("<hex>  <имя>" в строке).
func ParseSums(text string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(ln)
		if len(f) == 2 && len(f[0]) == 64 {
			out[strings.TrimPrefix(f[1], "*")] = strings.ToLower(f[0])
		}
	}
	return out
}

var LatestReleaseFn = func(ctx context.Context) (Release, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+Repo+"/releases/latest", nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return Release{}, fmt.Errorf("GitHub API HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out Release
	if err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return out, err
	}
	if out.Tag == "" {
		return out, fmt.Errorf("GitHub вернул релиз без тега")
	}
	out.Sums = map[string]string{}
	for _, a := range out.Assets {
		if a.Name != "sha256sum.txt" {
			continue
		}
		sreq, e := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
		if e != nil {
			break
		}
		sresp, e := c.Do(sreq)
		if e != nil {
			break // суммы - усиление, а не условие установки
		}
		b, _ := io.ReadAll(io.LimitReader(sresp.Body, 64<<10))
		sresp.Body.Close()
		if sresp.StatusCode == 200 {
			out.Sums = ParseSums(string(b))
		}
		break
	}
	return out, nil
}
