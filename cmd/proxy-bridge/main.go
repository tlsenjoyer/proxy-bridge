package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/tlsenjoyer/proxy-bridge/internal/autostart"
	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/daemon"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "check":
		err = runCheck(os.Args[2:])
	case "run":
		err = runServe(os.Args[2:])
	case "install":
		err = runInstall(os.Args[2:])
	case "uninstall":
		err = runUninstall(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  proxy-bridge check --config <path>")
	fmt.Fprintln(os.Stderr, "  proxy-bridge run --config <path> [--state-dir <dir>] [--mihomo-bin <path>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge install --config <path> [--state-dir <dir>]")
	fmt.Fprintln(os.Stderr, "  proxy-bridge uninstall [--state-dir <dir>]")
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return err
	}
	fmt.Printf("config OK: %d slot(s), %d bridge(s)\n", len(cfg.Slots), len(cfg.Bridges))
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	mihomoBin := fs.String("mihomo-bin", "", "path to proxy-bridge-mihomo binary (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return daemon.Run(ctx, daemon.RunOptions{
		ConfigPath: *cfgPath,
		StateDir:   *stateDir,
		MihomoBin:  *mihomoBin,
	})
}

func runInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.yaml")
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		return fmt.Errorf("--config is required")
	}

	res, err := autostart.Install(context.Background(), autostart.Options{
		ConfigPath:   *cfgPath,
		StateDir:     *stateDir,
		PassStateDir: *stateDir != "",
	})
	if err != nil {
		return err
	}
	if res.Activated {
		fmt.Printf("autostart installed (%s)\n", strings.Join(res.ArtifactPaths, ", "))
	} else {
		fmt.Printf("autostart files written (%s); user service manager not active\n", strings.Join(res.ArtifactPaths, ", "))
	}
	return nil
}

func runUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "", "local state directory (optional)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if _, err := autostart.Uninstall(context.Background(), autostart.Options{
		StateDir: *stateDir,
	}); err != nil {
		return err
	}
	fmt.Println("autostart uninstalled")
	return nil
}
