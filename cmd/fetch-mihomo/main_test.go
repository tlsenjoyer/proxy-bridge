package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func makeGzipArchive(t *testing.T, innerName string, content []byte) []byte {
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

func makeZipArchive(t *testing.T, innerName string, content []byte) []byte {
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

func TestPinnedAssetsCatalog(t *testing.T) {
	targets := []struct {
		goos      string
		goarch    string
		archive   string
		archSHA   string
		binSHA    string
		outBinary string
	}{
		{"linux", "amd64", "mihomo-linux-amd64-v1.19.35.gz", "1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a", "0f3f476f9d3ae85bc8f95fe397af7ab822a1c4548a66a2e60d5de176d0c92f4a", "proxy-bridge-mihomo"},
		{"linux", "arm64", "mihomo-linux-arm64-v1.19.35.gz", "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94", "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13", "proxy-bridge-mihomo"},
		{"windows", "amd64", "mihomo-windows-amd64-v1.19.35.zip", "802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18", "ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0", "proxy-bridge-mihomo.exe"},
		{"windows", "arm64", "mihomo-windows-arm64-v1.19.35.zip", "1c97ca17a867bad9a5052cb3a3e2773c7ae6da814acb662c6047549ed7c243d2", "3e673a3fe151bc27648a04a48067512fc51cf2995703869d4d0ce4045b9a4d16", "proxy-bridge-mihomo.exe"},
		{"darwin", "amd64", "mihomo-darwin-amd64-v1.19.35.gz", "ead02f9ad65da4d19419a28010c5b08196af80a7861bf947a8eb58682879c0b1", "83649fde02efe951e6256e67b657ee69784984480fe9c98710fc599a2ece1c7d", "proxy-bridge-mihomo"},
		{"darwin", "arm64", "mihomo-darwin-arm64-v1.19.35.gz", "82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7", "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05", "proxy-bridge-mihomo"},
	}

	for _, tc := range targets {
		spec, err := LookupAsset(tc.goos, tc.goarch)
		if err != nil {
			t.Fatalf("LookupAsset(%s, %s) failed: %v", tc.goos, tc.goarch, err)
		}
		if spec.ArchiveName != tc.archive {
			t.Errorf("%s/%s archive = %q, want %q", tc.goos, tc.goarch, spec.ArchiveName, tc.archive)
		}
		if spec.ArchiveSHA256 != tc.archSHA {
			t.Errorf("%s/%s archive sha = %q, want %q", tc.goos, tc.goarch, spec.ArchiveSHA256, tc.archSHA)
		}
		if spec.BinarySHA256 != tc.binSHA {
			t.Errorf("%s/%s binary sha = %q, want %q", tc.goos, tc.goarch, spec.BinarySHA256, tc.binSHA)
		}
		if spec.OutputName != tc.outBinary {
			t.Errorf("%s/%s output name = %q, want %q", tc.goos, tc.goarch, spec.OutputName, tc.outBinary)
		}
	}

	if _, err := LookupAsset("freebsd", "amd64"); err == nil {
		t.Fatal("expected error for unsupported OS/arch")
	}
}

func TestFetchGzipAndIdempotentCache(t *testing.T) {
	payload := []byte("fake-mihomo-linux-binary-contents")
	gzBytes := makeGzipArchive(t, "mihomo-linux-amd64", payload)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/mihomo-linux-amd64-v1.19.35.gz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(gzBytes)
	}))
	defer srv.Close()

	spec := AssetSpec{
		OS:            "linux",
		Arch:          "amd64",
		ArchiveName:   "mihomo-linux-amd64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: sha256Hex(gzBytes),
		BinarySHA256:  sha256Hex(payload),
		OutputName:    "proxy-bridge-mihomo",
	}

	outDir := t.TempDir()
	outPath, err := FetchAndVerify(srv.Client(), srv.URL, spec, outDir)
	if err != nil {
		t.Fatalf("FetchAndVerify failed: %v", err)
	}
	if outPath != filepath.Join(outDir, "proxy-bridge-mihomo") {
		t.Fatalf("unexpected outPath: %s", outPath)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("output content mismatch")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(outPath)
		if err != nil {
			t.Fatalf("stat output: %v", err)
		}
		if info.Mode()&0o111 == 0 {
			t.Fatalf("expected executable permissions, got %v", info.Mode())
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits.Load())
	}

	// Second call with valid file already present should skip HTTP download.
	if _, err := FetchAndVerify(srv.Client(), srv.URL, spec, outDir); err != nil {
		t.Fatalf("second FetchAndVerify failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached file to skip download, hits=%d", hits.Load())
	}
}

func TestFetchZipExtractsTargetEntry(t *testing.T) {
	payload := []byte("fake-mihomo-windows-exe")
	zipBytes := makeZipArchive(t, "mihomo-windows-amd64.exe", payload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mihomo-windows-amd64-v1.19.35.zip" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()

	spec := AssetSpec{
		OS:            "windows",
		Arch:          "amd64",
		ArchiveName:   "mihomo-windows-amd64-v1.19.35.zip",
		ArchiveFormat: "zip",
		InnerName:     "mihomo-windows-amd64.exe",
		ArchiveSHA256: sha256Hex(zipBytes),
		BinarySHA256:  sha256Hex(payload),
		OutputName:    "proxy-bridge-mihomo.exe",
	}

	outDir := t.TempDir()
	outPath, err := FetchAndVerify(srv.Client(), srv.URL, spec, outDir)
	if err != nil {
		t.Fatalf("FetchAndVerify zip failed: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("zip output content mismatch")
	}
}

func TestFetchRejectsArchiveAndBinaryChecksumMismatch(t *testing.T) {
	payload := []byte("real-binary")
	gzBytes := makeGzipArchive(t, "mihomo-linux-amd64", payload)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gzBytes)
	}))
	defer srv.Close()

	outDir := t.TempDir()

	// 1. Archive SHA mismatch
	badArch := AssetSpec{
		ArchiveName:   "mihomo-linux-amd64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: strings.Repeat("0", 64),
		BinarySHA256:  sha256Hex(payload),
		OutputName:    "proxy-bridge-mihomo",
	}
	if _, err := FetchAndVerify(srv.Client(), srv.URL, badArch, outDir); err == nil {
		t.Fatal("expected archive checksum mismatch error")
	}
	if _, err := os.Stat(filepath.Join(outDir, "proxy-bridge-mihomo")); !os.IsNotExist(err) {
		t.Fatal("expected no file written on archive checksum mismatch")
	}

	// 2. Archive SHA matches, extracted binary SHA mismatch
	badBin := AssetSpec{
		ArchiveName:   "mihomo-linux-amd64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: sha256Hex(gzBytes),
		BinarySHA256:  strings.Repeat("f", 64),
		OutputName:    "proxy-bridge-mihomo",
	}
	if _, err := FetchAndVerify(srv.Client(), srv.URL, badBin, outDir); err == nil {
		t.Fatal("expected binary checksum mismatch error")
	}
	if _, err := os.Stat(filepath.Join(outDir, "proxy-bridge-mihomo")); !os.IsNotExist(err) {
		t.Fatal("expected no file written on binary checksum mismatch")
	}
}

func TestFetchLicenseVerify(t *testing.T) {
	lic := []byte("GNU GENERAL PUBLIC LICENSE Version 3")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(lic)
	}))
	defer srv.Close()

	outPath := filepath.Join(t.TempDir(), "LICENSE-MIHOMO")
	if err := FetchLicense(srv.Client(), srv.URL, sha256Hex(lic), outPath); err != nil {
		t.Fatalf("FetchLicense failed: %v", err)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read license: %v", err)
	}
	if !bytes.Equal(got, lic) {
		t.Fatalf("license mismatch")
	}

	badOut := filepath.Join(t.TempDir(), "BAD-LICENSE")
	if err := FetchLicense(srv.Client(), srv.URL, strings.Repeat("a", 64), badOut); err == nil {
		t.Fatal("expected license checksum mismatch error")
	}
}
