package e2e_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const expectedMihomoLicenseSHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"

func TestLicensesAndThirdPartyNotices(t *testing.T) {
	root := filepath.Clean("..")

	mitBytes, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatalf("read LICENSE: %v", err)
	}
	mitText := string(mitBytes)
	for _, want := range []string{
		"MIT License",
		"Permission is hereby granted, free of charge",
		"THE SOFTWARE IS PROVIDED \"AS IS\"",
	} {
		if !strings.Contains(mitText, want) {
			t.Errorf("LICENSE missing expected text %q", want)
		}
	}

	mihomoLicenseBytes, err := os.ReadFile(filepath.Join(root, "LICENSE-MIHOMO"))
	if err != nil {
		t.Fatalf("read LICENSE-MIHOMO: %v", err)
	}
	sum := sha256.Sum256(mihomoLicenseBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != expectedMihomoLicenseSHA256 {
		t.Fatalf("LICENSE-MIHOMO SHA-256 = %s, want %s", gotSHA, expectedMihomoLicenseSHA256)
	}

	noticesBytes, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES.md"))
	if err != nil {
		t.Fatalf("read THIRD_PARTY_NOTICES.md: %v", err)
	}
	notices := string(noticesBytes)
	for _, want := range []string{
		"proxy-bridge",
		"MIT",
		"proxy-bridge-mihomo",
		"v1.19.35",
		"https://github.com/MetaCubeX/mihomo",
		"GPL-3.0",
		"LICENSE-MIHOMO",
	} {
		if !strings.Contains(notices, want) {
			t.Errorf("THIRD_PARTY_NOTICES.md missing expected reference %q", want)
		}
	}
}

func TestREADMECompliance(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	text := string(raw)

	required := []string{
		"proxy-bridge",
		"proxy-bridge-mihomo",
		"check",
		"run",
		"status",
		"restart",
		"update-subscription",
		"install",
		"uninstall",
		"subscription:",
		"url:",
		"refresh_interval:",
		"bridges:",
		"bridge_check:",
		"country_check:",
		"services:",
		"slots:",
		"name:",
		"port:",
		"egress:",
		"country:",
		"skip_cert_verify:",
		"socks5://",
		"http://",
		"https://",
		"login:pass@host:port",
		"host:port:login:pass",
		"host:port",
		"systemd --user",
		"wscript.exe",
		"LaunchAgent",
		"Syncthing",
		"*.sync-conflict-*",
		"PROCESS-NAME,proxy-bridge-mihomo,DIRECT",
		"Koala Clash",
		"Prizrak-Box",
		"macOS",
		"CI",
		"ручной проверки на Mac нет",
		"MIT",
		"GPL-3.0",
		"LICENSE",
		"LICENSE-MIHOMO",
		"THIRD_PARTY_NOTICES.md",
		"checksums.txt",
	}
	for _, want := range required {
		if !strings.Contains(text, want) {
			t.Errorf("README.md missing required content %q", want)
		}
	}

	prose := stripMarkdownCode(text)
	proseLower := strings.ToLower(prose)

	for _, term := range []string{
		"выходной прокси",
		"мост",
		"подписк",
		"слот",
		"блокировка слота",
	} {
		if !strings.Contains(proseLower, term) {
			t.Errorf("README.md prose missing glossary term %q", term)
		}
	}

	forbiddenPatterns := []struct {
		name string
		re   *regexp.Regexp
	}{
		{"резидент*", regexp.MustCompile(`(?i)(?:^|[^а-яёa-z0-9_])резидент[а-яё]*`)},
		{"egress", regexp.MustCompile(`(?i)\begress\b`)},
		{"промежуточный прокси/узел", regexp.MustCompile(`(?i)промежуточн[а-яё]+\s+(?:прокси|уз[а-яё]+)`)},
		{"dialer", regexp.MustCompile(`(?i)\bdialer\b`)},
		{"маппинг", regexp.MustCompile(`(?i)маппинг[а-яё]*`)},
		{"listener", regexp.MustCompile(`(?i)\blistener[a-z]*\b`)},
		{"канал", regexp.MustCompile(`(?i)(?:^|[^а-яёa-z0-9_])канал(?:а|у|ом|е|ы|ов|ам|ами|ах)?(?:$|[^а-яёa-z0-9_])`)},
	}
	for _, fp := range forbiddenPatterns {
		if loc := fp.re.FindString(prose); loc != "" {
			t.Errorf("README.md prose contains excluded glossary synonym %s: %q", fp.name, strings.TrimSpace(loc))
		}
	}
}

func stripMarkdownCode(md string) string {
	fencedRe := regexp.MustCompile("(?s)```.*?```")
	noFences := fencedRe.ReplaceAllString(md, " ")
	inlineRe := regexp.MustCompile("`[^`\n]+`")
	return inlineRe.ReplaceAllString(noFences, " ")
}
