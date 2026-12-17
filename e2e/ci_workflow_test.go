package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type ciWorkflow struct {
	Name string `yaml:"name"`
	On   struct {
		Push struct {
			Branches []string `yaml:"branches"`
		} `yaml:"push"`
		PullRequest yaml.Node `yaml:"pull_request"`
	} `yaml:"on"`
	Jobs map[string]struct {
		RunsOn   string `yaml:"runs-on"`
		Strategy struct {
			Matrix struct {
				OS []string `yaml:"os"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			If   string            `yaml:"if"`
			With map[string]string `yaml:"with"`
			Env  map[string]string `yaml:"env"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func TestCIWorkflowContract(t *testing.T) {
	workflowPath := filepath.Join("..", ".github", "workflows", "ci.yml")
	raw, err := os.ReadFile(workflowPath)
	if err != nil {
		t.Fatalf("read %s: %v", workflowPath, err)
	}

	var wf ciWorkflow
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse %s as YAML: %v", workflowPath, err)
	}

	for _, branch := range []string{"main", "feat/**"} {
		if !slices.Contains(wf.On.Push.Branches, branch) {
			t.Errorf("push.branches = %v, want %q included", wf.On.Push.Branches, branch)
		}
	}
	if wf.On.PullRequest.Kind == 0 {
		t.Errorf("expected pull_request trigger to be configured")
	}

	if len(wf.Jobs) == 0 {
		t.Fatal("expected at least one CI job")
	}

	var matrixOS []string
	var hasCheckout, hasSetupGo, hasFetchUnix, hasFetchWin, hasBuild, hasVet, hasRaceTest bool
	for _, job := range wf.Jobs {
		matrixOS = append(matrixOS, job.Strategy.Matrix.OS...)
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/checkout@") {
				hasCheckout = true
			}
			if strings.HasPrefix(step.Uses, "actions/setup-go@") {
				if step.With["go-version-file"] != "go.mod" {
					t.Errorf("setup-go go-version-file = %q, want %q", step.With["go-version-file"], "go.mod")
				}
				hasSetupGo = true
			}
			if strings.Contains(step.Run, "./cmd/fetch-mihomo") &&
				strings.Contains(step.Run, "PROXY_BRIDGE_MIHOMO_BIN") &&
				strings.Contains(step.Run, " -v") {
				if strings.Contains(step.Run, "proxy-bridge-mihomo.exe") {
					hasFetchWin = true
				} else if strings.Contains(step.Run, "proxy-bridge-mihomo") {
					hasFetchUnix = true
				}
			}
			if strings.Contains(step.Run, "go build") {
				hasBuild = true
			}
			if strings.Contains(step.Run, "go vet ./...") {
				hasVet = true
			}
			if strings.Contains(step.Run, "go test") &&
				strings.Contains(step.Run, "-race") &&
				strings.Contains(step.Run, "./...") {
				hasRaceTest = true
			}
		}
	}

	for _, wantOS := range []string{"ubuntu-latest", "windows-latest", "macos-latest"} {
		if !slices.Contains(matrixOS, wantOS) {
			t.Errorf("matrix.os = %v, missing %q", matrixOS, wantOS)
		}
	}

	checks := map[string]bool{
		"actions/checkout":          hasCheckout,
		"actions/setup-go":          hasSetupGo,
		"fetch-mihomo (Unix)":       hasFetchUnix,
		"fetch-mihomo (Windows)":    hasFetchWin,
		"go build":                  hasBuild,
		"go vet ./...":              hasVet,
		"go test -race ./...":       hasRaceTest,
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("CI workflow missing required step: %s", name)
		}
	}
}
