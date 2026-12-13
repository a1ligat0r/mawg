package agh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mawg/internal/singbox"
	"net/http"
	"strings"
	"time"
)

const Repo = "a1ligat0r/agh-for-MAWG"

type ReleaseAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}
type Release struct {
	Tag    string         `json:"tag_name"`
	Assets []ReleaseAsset `json:"assets"`
}

func AssetArch(a string) string {
	switch a {
	case "mipsle-softfloat":
		return "mipsle"
	case "mips-softfloat":
		return "mips"
	case "arm64":
		return "arm64"
	case "armv7":
		return "arm"
	case "386":
		return "386"
	case "amd64":
		return "amd64"
	case "riscv64":
		return "riscv64"
	}
	return ""
}
func (r Release) Asset(a string) (ReleaseAsset, bool) {
	arch := AssetArch(a)
	if arch == "" {
		return ReleaseAsset{}, false
	}
	for _, x := range r.Assets {
		if x.Name == "agh-for-mawg-"+strings.TrimPrefix(r.Tag, "v")+"-linux-"+arch+".tar.gz" || x.Name == "agh-for-mawg-"+r.Tag+"-linux-"+arch+".tar.gz" {
			return x, true
		}
	}
	return ReleaseAsset{}, false
}
func DetectArch() (string, string, error) { return singbox.DetectLxArch() }

var LatestReleaseFn = func(ctx context.Context) (Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+Repo+"/releases/latest", nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	c := &http.Client{Timeout: 15 * time.Second}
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
	return out, nil
}
