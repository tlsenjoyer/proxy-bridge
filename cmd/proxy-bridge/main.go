package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/autostart"
	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/daemon"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	redactor := redact.New()
	stdout := redact.NewWriter(os.Stdout, redactor)
	stderr := redact.NewWriter(os.Stderr, redactor)

	var err error
	switch os.Args[1] {
	case "check":
		err = runCheck(os.Args[2:], stdout, stderr, redactor)
	case "run":
		err = runServe(os.Args[2:], stderr, redactor)
	case "status":
		err = runStatus(os.Args[2:], stdout, stderr, redactor)
	case "restart":
		err = runRestart(os.Args[2:], stdout, stderr, redactor)
	case "update-subscription":
		err = runUpdateSubscription(os.Args[2:], stdout, stderr, redactor)
	case "install":
		err = runInstall(os.Args[2:], stdout, stderr, redactor)
	case "uninstall":
		err = runUninstall(os.Args[2:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", redactor.Error(err))
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  proxy-bridge check --config <path>")
	fmt.Fprintln(os.Stderr, "  proxy-bridge run --config <path> [--state-dir <dir>] [--mihomo-bin <path>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge status [--config <path>] [--state-dir <dir>] [--json]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge restart [--config <path>] [--state-dir <dir>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge update-subscription [--config <path>] [--state-dir <dir>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge install --config <path> [--state-dir <dir>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge uninstall [--state-dir <dir>]")
}

func seedRedactorFromConfigPath(r *redact.Redactor, cfgPath string) {
	if r == nil || strings.TrimSpace(cfgPath) == "" {
		return
	}
	if raw, err := os.ReadFile(cfgPath); err == nil {
		r.AddFromRawYAML(raw)
	}
	if cfg, err := config.LoadFile(cfgPath); err == nil {
		r.AddURL(cfg.Subscription.URL)
		for _, sl := range cfg.Slots {
			r.AddExitProxy(sl.ExitProxy)
			r.AddCredential(sl.ParsedExitProxy.Username, sl.ParsedExitProxy.Password)
		}
	}
}

func runCheck(args []string, stdout, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "config OK: %d slot(s), %d bridge(s)\n", len(cfg.Slots), len(cfg.Bridges))
	return nil
}

func runServe(args []string, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	mihomoBin := fs.String("mihomo-bin", "", "path to proxy-bridge-mihomo binary (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return daemon.Run(ctx, daemon.RunOptions{
		ConfigPath: *cfgPath,
		StateDir:   *stateDir,
		MihomoBin:  *mihomoBin,
		LogOut:     stderr,
	})
}

func runStatus(args []string, stdout, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml (optional)")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	asJSON := fs.Bool("json", false, "output status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := daemon.FetchStatus(ctx, *stateDir)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}
	_, err = io.WriteString(stdout, daemon.FormatStatus(st))
	return err
}

func runRestart(args []string, stdout, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml (optional)")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	if err := daemon.Restart(ctx, *stateDir); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "service restarted")
	return nil
}

func runUpdateSubscription(args []string, stdout, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("update-subscription", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml (optional)")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	res, err := daemon.UpdateSubscription(ctx, *stateDir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "subscription updated: %d active bridge(s)\n", res.Bridges)
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	return nil
}

func runInstall(args []string, stdout, stderr io.Writer, redactor *redact.Redactor) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to config.yaml")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}
	seedRedactorFromConfigPath(redactor, *cfgPath)

	res, err := autostart.Install(context.Background(), autostart.Options{
		ConfigPath:   *cfgPath,
		StateDir:     *stateDir,
		PassStateDir: *stateDir != "",
		Stderr:       stderr,
	})
	if err != nil {
		return err
	}
	if res.Activated {
		fmt.Fprintf(stdout, "autostart installed (%s)\n", strings.Join(res.ArtifactPaths, ", "))
	} else {
		fmt.Fprintf(stdout, "autostart files written (%s); user service manager not active\n", strings.Join(res.ArtifactPaths, ", "))
	}
	return nil
}

func runUninstall(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		StateDir: *stateDir,
		Stderr:   stderr,
	}); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "autostart uninstalled")
	return nil
}
