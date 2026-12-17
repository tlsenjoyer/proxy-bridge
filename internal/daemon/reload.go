package daemon

import (
	"github.com/tlsenjoyer/proxy-bridge/internal/config"
)

type slotDiff struct {
	Unchanged []config.SlotConfig
	Modified  []config.SlotConfig
	Added     []config.SlotConfig
	Removed   []config.SlotConfig
}

func (d slotDiff) ModifiedNames() []string {
	out := make([]string, 0, len(d.Modified))
	for _, s := range d.Modified {
		out = append(out, s.Name)
	}
	return out
}

func (d slotDiff) RemovedNames() []string {
	out := make([]string, 0, len(d.Removed))
	for _, s := range d.Removed {
		out = append(out, s.Name)
	}
	return out
}

func diffSlots(oldSlots, newSlots []config.SlotConfig) slotDiff {
	oldByName := make(map[string]config.SlotConfig, len(oldSlots))
	for _, s := range oldSlots {
		oldByName[s.Name] = s
	}

	seenNew := make(map[string]struct{}, len(newSlots))
	var diff slotDiff

	for _, ns := range newSlots {
		seenNew[ns.Name] = struct{}{}
		os, exists := oldByName[ns.Name]
		if !exists {
			diff.Added = append(diff.Added, ns)
			continue
		}
		if slotGateConfigEqual(os, ns) {
			diff.Unchanged = append(diff.Unchanged, ns)
		} else {
			diff.Modified = append(diff.Modified, ns)
		}
	}

	for _, os := range oldSlots {
		if _, ok := seenNew[os.Name]; !ok {
			diff.Removed = append(diff.Removed, os)
		}
	}
	return diff
}

func slotGateConfigEqual(a, b config.SlotConfig) bool {
	return a.Name == b.Name &&
		a.Port == b.Port &&
		a.Country == b.Country &&
		a.SkipCertVerify == b.SkipCertVerify &&
		a.ParsedEgress == b.ParsedEgress
}
