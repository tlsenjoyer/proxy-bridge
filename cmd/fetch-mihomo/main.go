package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	MihomoVersion      = "v1.19.35"
	DefaultBaseURL     = "https://github.com/MetaCubeX/mihomo/releases/download/" + MihomoVersion
	DefaultLicenseURL  = "https://raw.githubusercontent.com/MetaCubeX/mihomo/" + MihomoVersion + "/LICENSE"
	DefaultLicenseSHA  = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
	maxDownloadBytes   = 200 << 20
	maxExtractedBytes  = 256 << 20
)

// AssetSpec describes a pinned Mihomo release archive and its expected SHA-256 checksums.
type AssetSpec struct {
	OS            string
	Arch          string
	ArchiveName   string
	ArchiveFormat string // "gz" or "zip"
	InnerName     string // zip entry name when ArchiveFormat == "zip"
	ArchiveSHA256 string
	BinarySHA256  string
	OutputName    string
}

var pinnedAssets = []AssetSpec{
	{
		OS:            "linux",
		Arch:          "amd64",
		ArchiveName:   "mihomo-linux-amd64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: "1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a",
		BinarySHA256:  "0f3f476f9d3ae85bc8f95fe397af7ab822a1c4548a66a2e60d5de176d0c92f4a",
		OutputName:    "proxy-bridge-mihomo",
	},
	{
		OS:            "linux",
		Arch:          "arm64",
		ArchiveName:   "mihomo-linux-arm64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94",
		BinarySHA256:  "482a2c247334e892356598d956d492067d100cc7cc874145b0e0c96e4529db13",
		OutputName:    "proxy-bridge-mihomo",
	},
	{
		OS:            "windows",
		Arch:          "amd64",
		ArchiveName:   "mihomo-windows-amd64-v1.19.35.zip",
		ArchiveFormat: "zip",
		InnerName:     "mihomo-windows-amd64.exe",
		ArchiveSHA256: "802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18",
		BinarySHA256:  "ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0",
		OutputName:    "proxy-bridge-mihomo.exe",
	},
	{
		OS:            "windows",
		Arch:          "arm64",
		ArchiveName:   "mihomo-windows-arm64-v1.19.35.zip",
		ArchiveFormat: "zip",
		InnerName:     "mihomo-windows-arm64.exe",
		ArchiveSHA256: "1c97ca17a867bad9a5052cb3a3e2773c7ae6da814acb662c6047549ed7c243d2",
		BinarySHA256:  "3e673a3fe151bc27648a04a48067512fc51cf2995703869d4d0ce4045b9a4d16",
		OutputName:    "proxy-bridge-mihomo.exe",
	},
	{
		OS:            "darwin",
		Arch:          "amd64",
		ArchiveName:   "mihomo-darwin-amd64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: "ead02f9ad65da4d19419a28010c5b08196af80a7861bf947a8eb58682879c0b1",
		BinarySHA256:  "83649fde02efe951e6256e67b657ee69784984480fe9c98710fc599a2ece1c7d",
		OutputName:    "proxy-bridge-mihomo",
	},
	{
		OS:            "darwin",
		Arch:          "arm64",
		ArchiveName:   "mihomo-darwin-arm64-v1.19.35.gz",
		ArchiveFormat: "gz",
		ArchiveSHA256: "82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7",
		BinarySHA256:  "059cdc6ea7b10b4fdbf61be6541160a833a095f53ba1618aec3363a8c37c0f05",
		OutputName:    "proxy-bridge-mihomo",
	},
}

// LookupAsset returns the pinned AssetSpec for a given OS and architecture.
func LookupAsset(goos, goarch string) (AssetSpec, error) {
	for _, a := range pinnedAssets {
		if a.OS == goos && a.Arch == goarch {
			return a, nil
		}
	}
	return AssetSpec{}, fmt.Errorf("unsupported target %s/%s for Mihomo %s", goos, goarch, MihomoVersion)
}

// FetchAndVerify downloads, checksum-verifies, and extracts proxy-bridge-mihomo into outDir.
func FetchAndVerify(client *http.Client, baseURL string, spec AssetSpec, outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("create output directory: %w", err)
	}
	outPath := filepath.Join(outDir, spec.OutputName)

	if ok, err := fileMatchesSHA256(outPath, spec.BinarySHA256); err == nil && ok {
		if err := ensureExecutable(outPath); err != nil {
			return "", err
		}
		return outPath, nil
	}

	assetURL := strings.TrimRight(baseURL, "/") + "/" + spec.ArchiveName
	archiveBytes, err := downloadBytes(client, assetURL, maxDownloadBytes)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", spec.ArchiveName, err)
	}

	gotArchiveSHA := sumSHA256(archiveBytes)
	if !strings.EqualFold(gotArchiveSHA, spec.ArchiveSHA256) {
		return "", fmt.Errorf("archive SHA-256 mismatch for %s: got %s want %s", spec.ArchiveName, gotArchiveSHA, spec.ArchiveSHA256)
	}

	binReader, closeFn, err := openArchiveBinary(spec, archiveBytes)
	if err != nil {
		return "", err
	}
	defer closeFn()

	if err := writeVerifiedFile(outPath, io.LimitReader(binReader, maxExtractedBytes+1), spec.BinarySHA256, 0o755); err != nil {
		return "", fmt.Errorf("extract %s: %w", spec.OutputName, err)
	}
	return outPath, nil
}

// FetchLicense downloads and SHA-256 verifies the Mihomo GPL-3.0 license file.
func FetchLicense(client *http.Client, licenseURL, expectedSHA, outPath string) error {
	if ok, err := fileMatchesSHA256(outPath, expectedSHA); err == nil && ok {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return fmt.Errorf("create license directory: %w", err)
	}
	data, err := downloadBytes(client, licenseURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download license: %w", err)
	}
	if err := writeVerifiedFile(outPath, bytes.NewReader(data), expectedSHA, 0o644); err != nil {
		return fmt.Errorf("verify license: %w", err)
	}
	return nil
}

func openArchiveBinary(spec AssetSpec, archiveBytes []byte) (io.Reader, func(), error) {
	switch spec.ArchiveFormat {
	case "gz":
		gr, err := gzip.NewReader(bytes.NewReader(archiveBytes))
		if err != nil {
			return nil, nil, fmt.Errorf("open gzip archive: %w", err)
		}
		return gr, func() { _ = gr.Close() }, nil
	case "zip":
		zr, err := zip.NewReader(bytes.NewReader(archiveBytes), int64(len(archiveBytes)))
		if err != nil {
			return nil, nil, fmt.Errorf("open zip archive: %w", err)
		}
		for _, f := range zr.File {
			if f.Name == spec.InnerName || filepath.Base(f.Name) == spec.InnerName {
				rc, err := f.Open()
				if err != nil {
					return nil, nil, fmt.Errorf("open zip entry %s: %w", spec.InnerName, err)
				}
				return rc, func() { _ = rc.Close() }, nil
			}
		}
		return nil, nil, fmt.Errorf("zip entry %q not found in %s", spec.InnerName, spec.ArchiveName)
	default:
		return nil, nil, fmt.Errorf("unsupported archive format %q", spec.ArchiveFormat)
	}
}

func writeVerifiedFile(outPath string, r io.Reader, expectedSHA string, mode os.FileMode) error {
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".fetch-mihomo-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		return err
	}
	if n > maxExtractedBytes {
		return fmt.Errorf("extracted size exceeds limit (%d bytes)", maxExtractedBytes)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSHA, expectedSHA) {
		return fmt.Errorf("SHA-256 mismatch: got %s want %s", gotSHA, expectedSHA)
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func downloadBytes(client *http.Client, targetURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("download exceeds %d bytes limit", limit)
	}
	return data, nil
}

func fileMatchesSHA256(path, expectedSHA string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), expectedSHA), nil
}

func ensureExecutable(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return os.Chmod(path, 0o755)
}

func sumSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func main() {
	var (
		goos       = flag.String("os", runtime.GOOS, "target OS (linux, windows, darwin)")
		goarch     = flag.String("arch", runtime.GOARCH, "target architecture (amd64, arm64)")
		outDir     = flag.String("out-dir", ".", "directory to write proxy-bridge-mihomo binary")
		baseURL    = flag.String("base-url", DefaultBaseURL, "base download URL")
		licenseOut = flag.String("license-out", "", "optional path to download and verify Mihomo LICENSE")
		licenseURL = flag.String("license-url", DefaultLicenseURL, "Mihomo LICENSE URL")
	)
	flag.Parse()

	spec, err := LookupAsset(*goos, *goarch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	client := &http.Client{Timeout: 5 * time.Minute}
	outPath, err := FetchAndVerify(client, *baseURL, spec, *outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("verified %s (%s/%s) -> %s\n", MihomoVersion, spec.OS, spec.Arch, outPath)

	if *licenseOut != "" {
		if err := FetchLicense(client, *licenseURL, DefaultLicenseSHA, *licenseOut); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("verified license -> %s\n", *licenseOut)
	}
}
