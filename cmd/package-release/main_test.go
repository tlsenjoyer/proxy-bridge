package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeGzipBytes(t *testing.T, innerName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	gw.Name = innerName
	if _, err := gw.Write(content); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func makeZipBytes(t *testing.T, innerName string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(innerName)
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

type archiveEntry struct {
	mode os.FileMode
	data []byte
}

func readArchiveEntries(t *testing.T, archivePath string) map[string]archiveEntry {
	t.Helper()
	entries := make(map[string]archiveEntry)
	if strings.HasSuffix(archivePath, ".zip") {
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			t.Fatalf("open zip %s: %v", archivePath, err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open zip entry %s: %v", f.Name, err)
			}
			data, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("read zip entry %s: %v", f.Name, err)
			}
			entries[f.Name] = archiveEntry{mode: f.Mode(), data: data}
		}
		return entries
	}

	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open tar.gz %s: %v", archivePath, err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar read %s: %v", hdr.Name, err)
		}
		entries[hdr.Name] = archiveEntry{mode: os.FileMode(hdr.Mode), data: data}
	}
	return entries
}

func TestPackageReleaseRealWithVerifiedMihomo(t *testing.T) {
	mihomoBin := os.Getenv(mihomo.EnvBinaryPath)
	if mihomoBin == "" {
		t.Skip("PROXY_BRIDGE_MIHOMO_BIN not set")
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}
	outDir := t.TempDir()

	res, err := Package(Options{
		GOOS:      runtime.GOOS,
		GOARCH:    runtime.GOARCH,
		Version:   "v1.2.3",
		OutDir:    outDir,
		RepoRoot:  repoRoot,
		MihomoBin: mihomoBin,
	})
	if err != nil {
		t.Fatalf("Package failed: %v", err)
	}

	ext := ".tar.gz"
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		ext = ".zip"
		exeSuffix = ".exe"
	}
	wantPrefix := "proxy-bridge-v1.2.3-" + runtime.GOOS + "-" + runtime.GOARCH
	wantArchive := filepath.Join(outDir, wantPrefix+ext)
	if res.ArchivePath != wantArchive {
		t.Fatalf("ArchivePath = %q, want %q", res.ArchivePath, wantArchive)
	}

	entries := readArchiveEntries(t, res.ArchivePath)
	wantFiles := []string{
		wantPrefix + "/LICENSE",
		wantPrefix + "/LICENSE-MIHOMO",
		wantPrefix + "/README.md",
		wantPrefix + "/THIRD_PARTY_NOTICES.md",
		wantPrefix + "/proxy-bridge" + exeSuffix,
		wantPrefix + "/proxy-bridge-mihomo" + exeSuffix,
	}
	var gotFiles []string
	for k := range entries {
		gotFiles = append(gotFiles, k)
	}
	sort.Strings(gotFiles)
	sort.Strings(wantFiles)
	if strings.Join(gotFiles, ",") != strings.Join(wantFiles, ",") {
		t.Fatalf("archive entries = %v, want %v", gotFiles, wantFiles)
	}

	if got := sha256Hex(entries[wantPrefix+"/LICENSE-MIHOMO"].data); got != mihomo.DefaultLicenseSHA {
		t.Errorf("packaged LICENSE-MIHOMO SHA-256 = %s, want %s", got, mihomo.DefaultLicenseSHA)
	}

	wantMihomoBytes, err := os.ReadFile(mihomoBin)
	if err != nil {
		t.Fatalf("read source mihomoBin: %v", err)
	}
	if !bytes.Equal(entries[wantPrefix+"/proxy-bridge-mihomo"+exeSuffix].data, wantMihomoBytes) {
		t.Errorf("packaged proxy-bridge-mihomo content mismatch")
	}
	if len(entries[wantPrefix+"/proxy-bridge"+exeSuffix].data) == 0 {
		t.Errorf("packaged proxy-bridge binary is empty")
	}

	if runtime.GOOS != "windows" {
		for _, bin := range []string{wantPrefix + "/proxy-bridge", wantPrefix + "/proxy-bridge-mihomo"} {
			if entries[bin].mode&0o111 == 0 {
				t.Errorf("%s mode = %v, want executable bit set", bin, entries[bin].mode)
			}
		}
	}

	archiveBytes, err := os.ReadFile(res.ArchivePath)
	if err != nil {
		t.Fatalf("read archive: %v", err)
	}
	wantSumLine := sha256Hex(archiveBytes) + "  " + filepath.Base(res.ArchivePath)
	checksumsBytes, err := os.ReadFile(filepath.Join(outDir, "checksums.txt"))
	if err != nil {
		t.Fatalf("read checksums.txt: %v", err)
	}
	if strings.TrimSpace(string(checksumsBytes)) != wantSumLine {
		t.Errorf("checksums.txt = %q, want %q", strings.TrimSpace(string(checksumsBytes)), wantSumLine)
	}
}

func TestPackageReleaseRejectsBadMihomoAndBadVersion(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}
	outDir := t.TempDir()
	fakeBin := filepath.Join(t.TempDir(), "fake-mihomo")
	if err := os.WriteFile(fakeBin, []byte("tampered"), 0o755); err != nil {
		t.Fatalf("write fakeBin: %v", err)
	}

	if _, err := Package(Options{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Version:   "v1.0.0",
		OutDir:    outDir,
		RepoRoot:  repoRoot,
		MihomoBin: fakeBin,
	}); err == nil {
		t.Fatal("expected error for tampered mihomo binary")
	}

	if _, err := Package(Options{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Version:   "../bad",
		OutDir:    outDir,
		RepoRoot:  repoRoot,
		MihomoBin: fakeBin,
	}); err == nil {
		t.Fatal("expected error for invalid version string")
	}
}

func TestPackageReleaseCrossCompileWindowsAndDarwinWithMockFetch(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}

	winPayload := []byte("MZ-mock-mihomo-win-arm64")
	winZip := makeZipBytes(t, "mihomo-windows-arm64.exe", winPayload)
	darwinPayload := []byte("mock-mihomo-darwin-arm64")
	darwinGz := makeGzipBytes(t, "mihomo-darwin-arm64", darwinPayload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mihomo-windows-arm64-v1.19.35.zip":
			_, _ = w.Write(winZip)
		case "/mihomo-darwin-arm64-v1.19.35.gz":
			_, _ = w.Write(darwinGz)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	mockLookup := func(goos, goarch string) (mihomo.AssetSpec, error) {
		switch goos + "/" + goarch {
		case "windows/arm64":
			return mihomo.AssetSpec{
				OS:            "windows",
				Arch:          "arm64",
				ArchiveName:   "mihomo-windows-arm64-v1.19.35.zip",
				ArchiveFormat: "zip",
				InnerName:     "mihomo-windows-arm64.exe",
				ArchiveSHA256: sha256Hex(winZip),
				BinarySHA256:  sha256Hex(winPayload),
				OutputName:    "proxy-bridge-mihomo.exe",
			}, nil
		case "darwin/arm64":
			return mihomo.AssetSpec{
				OS:            "darwin",
				Arch:          "arm64",
				ArchiveName:   "mihomo-darwin-arm64-v1.19.35.gz",
				ArchiveFormat: "gz",
				ArchiveSHA256: sha256Hex(darwinGz),
				BinarySHA256:  sha256Hex(darwinPayload),
				OutputName:    "proxy-bridge-mihomo",
			}, nil
		default:
			return mihomo.LookupAsset(goos, goarch)
		}
	}

	outDir := t.TempDir()
	cacheDir := t.TempDir()

	winRes, err := Package(Options{
		GOOS:          "windows",
		GOARCH:        "arm64",
		Version:       "v0.9.0",
		OutDir:        outDir,
		RepoRoot:      repoRoot,
		MihomoBaseURL: srv.URL,
		CacheDir:      cacheDir,
		LookupAsset:   mockLookup,
	})
	if err != nil {
		t.Fatalf("Package windows/arm64 failed: %v", err)
	}
	winEntries := readArchiveEntries(t, winRes.ArchivePath)
	winPrefix := "proxy-bridge-v0.9.0-windows-arm64"
	if !bytes.HasPrefix(winEntries[winPrefix+"/proxy-bridge.exe"].data, []byte("MZ")) {
		t.Errorf("expected PE executable header (MZ) for cross-compiled proxy-bridge.exe")
	}
	if !bytes.Equal(winEntries[winPrefix+"/proxy-bridge-mihomo.exe"].data, winPayload) {
		t.Errorf("windows mihomo payload mismatch")
	}

	darwinRes, err := Package(Options{
		GOOS:          "darwin",
		GOARCH:        "arm64",
		Version:       "v0.9.0",
		OutDir:        outDir,
		RepoRoot:      repoRoot,
		MihomoBaseURL: srv.URL,
		CacheDir:      cacheDir,
		LookupAsset:   mockLookup,
	})
	if err != nil {
		t.Fatalf("Package darwin/arm64 failed: %v", err)
	}
	darwinEntries := readArchiveEntries(t, darwinRes.ArchivePath)
	darwinPrefix := "proxy-bridge-v0.9.0-darwin-arm64"
	if len(darwinEntries[darwinPrefix+"/proxy-bridge"].data) == 0 {
		t.Errorf("expected non-empty cross-compiled darwin proxy-bridge binary")
	}
	if !bytes.Equal(darwinEntries[darwinPrefix+"/proxy-bridge-mihomo"].data, darwinPayload) {
		t.Errorf("darwin mihomo payload mismatch")
	}

	checksumData, err := os.ReadFile(filepath.Join(outDir, "checksums.txt"))
	if err != nil {
		t.Fatalf("read checksums.txt: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(checksumData)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 checksum lines, got %d: %q", len(lines), string(checksumData))
	}
	if !strings.Contains(lines[0], "proxy-bridge-v0.9.0-darwin-arm64.tar.gz") ||
		!strings.Contains(lines[1], "proxy-bridge-v0.9.0-windows-arm64.zip") {
		t.Errorf("unexpected sorted checksums.txt lines: %v", lines)
	}
}
