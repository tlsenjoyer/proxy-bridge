package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
)

var fixedModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Options configures a single-target proxy-bridge release archive build.
type Options struct {
	GOOS          string
	GOARCH        string
	Version       string
	OutDir        string
	RepoRoot      string
	MihomoBin     string
	MihomoBaseURL string
	CacheDir      string
	LookupAsset   func(goos, goarch string) (mihomo.AssetSpec, error)
}

// Result describes the produced release archive and checksum.
type Result struct {
	ArchivePath string
	SHA256      string
}

type stagedFile struct {
	ArchiveRelPath string
	SourcePath     string
	Mode           os.FileMode
}

// Package builds proxy-bridge for GOOS/GOARCH, verifies Mihomo and license files,
// writes the release archive into OutDir, and updates checksums.txt.
func Package(opts Options) (Result, error) {
	if opts.GOOS == "" {
		opts.GOOS = runtime.GOOS
	}
	if opts.GOARCH == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if err := validateVersion(opts.Version); err != nil {
		return Result{}, err
	}
	if strings.TrimSpace(opts.OutDir) == "" {
		opts.OutDir = "dist"
	}
	if strings.TrimSpace(opts.RepoRoot) == "" {
		opts.RepoRoot = "."
	}
	if strings.TrimSpace(opts.MihomoBaseURL) == "" {
		opts.MihomoBaseURL = mihomo.DefaultBaseURL
	}
	lookup := opts.LookupAsset
	if lookup == nil {
		lookup = mihomo.LookupAsset
	}

	spec, err := lookup(opts.GOOS, opts.GOARCH)
	if err != nil {
		return Result{}, err
	}

	repoRoot, err := filepath.Abs(opts.RepoRoot)
	if err != nil {
		return Result{}, fmt.Errorf("resolve repo root: %w", err)
	}
	outDir, err := filepath.Abs(opts.OutDir)
	if err != nil {
		return Result{}, fmt.Errorf("resolve out-dir: %w", err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return Result{}, fmt.Errorf("create out-dir: %w", err)
	}

	if err := verifyRepoFiles(repoRoot); err != nil {
		return Result{}, err
	}

	mihomoPath, err := resolveMihomoBinary(opts, spec)
	if err != nil {
		return Result{}, err
	}

	stageDir, err := os.MkdirTemp("", "proxy-bridge-stage-*")
	if err != nil {
		return Result{}, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()

	proxyBridgeName := "proxy-bridge"
	if opts.GOOS == "windows" {
		proxyBridgeName = "proxy-bridge.exe"
	}
	stagedProxyBridge := filepath.Join(stageDir, proxyBridgeName)
	if err := buildProxyBridge(repoRoot, opts.GOOS, opts.GOARCH, stagedProxyBridge); err != nil {
		return Result{}, err
	}

	prefix := fmt.Sprintf("proxy-bridge-%s-%s-%s", opts.Version, opts.GOOS, opts.GOARCH)
	files := []stagedFile{
		{ArchiveRelPath: path.Join(prefix, "LICENSE"), SourcePath: filepath.Join(repoRoot, "LICENSE"), Mode: 0o644},
		{ArchiveRelPath: path.Join(prefix, "LICENSE-MIHOMO"), SourcePath: filepath.Join(repoRoot, "LICENSE-MIHOMO"), Mode: 0o644},
		{ArchiveRelPath: path.Join(prefix, "README.md"), SourcePath: filepath.Join(repoRoot, "README.md"), Mode: 0o644},
		{ArchiveRelPath: path.Join(prefix, "THIRD_PARTY_NOTICES.md"), SourcePath: filepath.Join(repoRoot, "THIRD_PARTY_NOTICES.md"), Mode: 0o644},
		{ArchiveRelPath: path.Join(prefix, proxyBridgeName), SourcePath: stagedProxyBridge, Mode: 0o755},
		{ArchiveRelPath: path.Join(prefix, spec.OutputName), SourcePath: mihomoPath, Mode: 0o755},
	}

	archiveName := prefix + ".tar.gz"
	if opts.GOOS == "windows" {
		archiveName = prefix + ".zip"
	}
	archivePath := filepath.Join(outDir, archiveName)

	if opts.GOOS == "windows" {
		if err := writeZipArchive(archivePath, files); err != nil {
			return Result{}, err
		}
	} else {
		if err := writeTarGzArchive(archivePath, files); err != nil {
			return Result{}, err
		}
	}

	sum, err := mihomo.FileSHA256(archivePath)
	if err != nil {
		return Result{}, fmt.Errorf("hash archive: %w", err)
	}
	if err := updateChecksumsFile(filepath.Join(outDir, "checksums.txt"), archiveName, sum); err != nil {
		return Result{}, err
	}

	return Result{
		ArchivePath: archivePath,
		SHA256:      sum,
	}, nil
}

func validateVersion(v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || trimmed != v {
		return errors.New("version must be non-empty without surrounding whitespace")
	}
	if strings.ContainsAny(v, "/\\ \t\r\n") || strings.Contains(v, "..") {
		return fmt.Errorf("invalid version %q", v)
	}
	return nil
}

func verifyRepoFiles(repoRoot string) error {
	required := []string{"LICENSE", "LICENSE-MIHOMO", "THIRD_PARTY_NOTICES.md", "README.md"}
	for _, name := range required {
		p := filepath.Join(repoRoot, name)
		info, err := os.Stat(p)
		if err != nil {
			return fmt.Errorf("missing required release file %s: %w", name, err)
		}
		if info.IsDir() || info.Size() == 0 {
			return fmt.Errorf("invalid release file %s", name)
		}
	}
	if err := mihomo.VerifyFileSHA256(filepath.Join(repoRoot, "LICENSE-MIHOMO"), mihomo.DefaultLicenseSHA); err != nil {
		return fmt.Errorf("verify LICENSE-MIHOMO: %w", err)
	}
	return nil
}

func resolveMihomoBinary(opts Options, spec mihomo.AssetSpec) (string, error) {
	if strings.TrimSpace(opts.MihomoBin) != "" {
		if err := mihomo.VerifyFileSHA256(opts.MihomoBin, spec.BinarySHA256); err != nil {
			return "", fmt.Errorf("verify -mihomo-bin: %w", err)
		}
		return opts.MihomoBin, nil
	}

	cacheDir := opts.CacheDir
	if strings.TrimSpace(cacheDir) == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		cacheDir = filepath.Join(base, "proxy-bridge-release-cache")
	}
	targetCacheDir := filepath.Join(cacheDir, spec.OS+"-"+spec.Arch)
	client := &http.Client{Timeout: 5 * time.Minute}
	path, err := mihomo.FetchAndVerify(client, opts.MihomoBaseURL, spec, targetCacheDir)
	if err != nil {
		return "", fmt.Errorf("fetch mihomo for %s/%s: %w", spec.OS, spec.Arch, err)
	}
	return path, nil
}

func buildProxyBridge(repoRoot, goos, goarch, outPath string) error {
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", outPath, "./cmd/proxy-bridge")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(),
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)
	var stderr bytes.Buffer
	cmd.Stdout = &stderr
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("go build proxy-bridge (%s/%s): %w: %s", goos, goarch, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func writeTarGzArchive(outPath string, files []stagedFile) error {
	return writeAtomic(outPath, 0o644, func(w io.Writer) error {
		gw := gzip.NewWriter(w)
		tw := tar.NewWriter(gw)
		for _, sf := range files {
			info, err := os.Stat(sf.SourcePath)
			if err != nil {
				return err
			}
			hdr := &tar.Header{
				Name:    sf.ArchiveRelPath,
				Size:    info.Size(),
				Mode:    int64(sf.Mode),
				ModTime: fixedModTime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(sf.SourcePath)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		return gw.Close()
	})
}

func writeZipArchive(outPath string, files []stagedFile) error {
	return writeAtomic(outPath, 0o644, func(w io.Writer) error {
		zw := zip.NewWriter(w)
		for _, sf := range files {
			info, err := os.Stat(sf.SourcePath)
			if err != nil {
				return err
			}
			hdr, err := zip.FileInfoHeader(info)
			if err != nil {
				return err
			}
			hdr.Name = sf.ArchiveRelPath
			hdr.Method = zip.Deflate
			hdr.Modified = fixedModTime
			hdr.SetMode(sf.Mode)

			ew, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			f, err := os.Open(sf.SourcePath)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(ew, f)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
		return zw.Close()
	})
}

func writeAtomic(outPath string, mode os.FileMode, writeFn func(io.Writer) error) error {
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".package-release-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := writeFn(tmp); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func updateChecksumsFile(checksumsPath, archiveName, sum string) error {
	entries := make(map[string]string)
	if existing, err := os.ReadFile(checksumsPath); err == nil {
		for _, line := range strings.Split(string(existing), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				entries[fields[len(fields)-1]] = fields[0]
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read checksums.txt: %w", err)
	}
	entries[archiveName] = sum

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&buf, "%s  %s\n", entries[name], name)
	}
	return writeAtomic(checksumsPath, 0o644, func(w io.Writer) error {
		_, err := w.Write(buf.Bytes())
		return err
	})
}

func main() {
	var opts Options
	flag.StringVar(&opts.GOOS, "goos", runtime.GOOS, "target OS (linux, windows, darwin)")
	flag.StringVar(&opts.GOARCH, "goarch", runtime.GOARCH, "target architecture (amd64, arm64)")
	flag.StringVar(&opts.Version, "version", "dev", "release version label (e.g. v1.0.0)")
	flag.StringVar(&opts.OutDir, "out-dir", "dist", "output directory for release archive and checksums.txt")
	flag.StringVar(&opts.MihomoBin, "mihomo-bin", "", "optional path to pre-downloaded proxy-bridge-mihomo binary (SHA-256 verified)")
	flag.StringVar(&opts.MihomoBaseURL, "mihomo-base-url", mihomo.DefaultBaseURL, "base download URL for Mihomo assets when -mihomo-bin is omitted")
	flag.StringVar(&opts.RepoRoot, "repo-root", ".", "repository root containing cmd/proxy-bridge, LICENSE, LICENSE-MIHOMO, THIRD_PARTY_NOTICES.md, README.md")
	flag.Parse()

	res, err := Package(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("packaged %s (sha256: %s)\n", res.ArchivePath, res.SHA256)
}
