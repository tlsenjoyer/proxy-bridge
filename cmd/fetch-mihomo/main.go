package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
)

const (
	MihomoVersion     = mihomo.PinnedVersion
	DefaultBaseURL    = mihomo.DefaultBaseURL
	DefaultLicenseURL = mihomo.DefaultLicenseURL
	DefaultLicenseSHA = mihomo.DefaultLicenseSHA
)

// AssetSpec aliases mihomo.AssetSpec for compatibility with fetch-mihomo callers/tests.
type AssetSpec = mihomo.AssetSpec

// LookupAsset returns the pinned AssetSpec for a given OS and architecture.
func LookupAsset(goos, goarch string) (AssetSpec, error) {
	return mihomo.LookupAsset(goos, goarch)
}

// FetchAndVerify downloads, checksum-verifies, and extracts proxy-bridge-mihomo into outDir.
func FetchAndVerify(client *http.Client, baseURL string, spec AssetSpec, outDir string) (string, error) {
	return mihomo.FetchAndVerify(client, baseURL, spec, outDir)
}

// FetchLicense downloads and SHA-256 verifies the Mihomo GPL-3.0 license file.
func FetchLicense(client *http.Client, licenseURL, expectedSHA, outPath string) error {
	return mihomo.FetchLicense(client, licenseURL, expectedSHA, outPath)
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
