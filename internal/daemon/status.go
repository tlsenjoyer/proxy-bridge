package daemon

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/tlsenjoyer/proxy-bridge/internal/config"
	"github.com/tlsenjoyer/proxy-bridge/internal/mihomo"
	"github.com/tlsenjoyer/proxy-bridge/internal/redact"
)

// BridgeStatus describes the availability and latency of a configured bridge node.
type BridgeStatus struct {
	Name    string `json:"name"`
	Alive   bool   `json:"alive"`
	DelayMS int    `json:"delay_ms"`
	Missing bool   `json:"missing,omitempty"`
}

// StatusSnapshot is the complete diagnostic state returned by `proxy-bridge status`.
type StatusSnapshot struct {
	PID            int            `json:"pid"`
	MihomoPID      int            `json:"mihomo_pid"`
	SelectedBridge string         `json:"selected_bridge"`
	Bridges        []BridgeStatus `json:"bridges"`
	Slots          []SlotState    `json:"slots"`
	Warnings       []string       `json:"warnings,omitempty"`
}

func buildStatus(
	ctx context.Context,
	cfg *config.Config,
	missingBridges []string,
	subWarning string,
	configWarning string,
	proc *mihomo.Process,
	gateCtrl *GateController,
	redactor *redact.Redactor,
) (*StatusSnapshot, error) {
	groupNow, proxies, err := proc.ProxyStatuses(ctx)
	if err != nil {
		return nil, redactor.Error(err)
	}

	missingSet := make(map[string]struct{}, len(missingBridges))
	for _, m := range missingBridges {
		missingSet[m] = struct{}{}
	}

	bridgeStatuses := make([]BridgeStatus, 0, len(cfg.Bridges))
	for _, name := range cfg.Bridges {
		if _, isMissing := missingSet[name]; isMissing {
			bridgeStatuses = append(bridgeStatuses, BridgeStatus{
				Name:    name,
				Alive:   false,
				DelayMS: 0,
				Missing: true,
			})
			continue
		}
		info, ok := proxies[name]
		if !ok {
			bridgeStatuses = append(bridgeStatuses, BridgeStatus{
				Name:    name,
				Alive:   false,
				DelayMS: 0,
				Missing: true,
			})
			continue
		}
		delay := 0
		if len(info.History) > 0 {
			delay = info.History[len(info.History)-1].Delay
		}
		bridgeStatuses = append(bridgeStatuses, BridgeStatus{
			Name:    name,
			Alive:   info.Alive,
			DelayMS: delay,
		})
	}

	selected := "none"
	if groupNow != "" && groupNow != "REJECT" {
		if info, ok := proxies[groupNow]; ok && info.Alive {
			selected = groupNow
		}
	}

	slots := gateCtrl.Snapshot()
	for i := range slots {
		slots[i].BlockReason = redactor.String(slots[i].BlockReason)
		slots[i].ExitProxy = redactor.String(slots[i].ExitProxy)
		for j := range slots[i].Services {
			slots[i].Services[j].Service = redactor.String(slots[i].Services[j].Service)
			slots[i].Services[j].Error = redactor.String(slots[i].Services[j].Error)
		}
	}

	var warnings []string
	if configWarning != "" {
		warnings = append(warnings, redactor.String(configWarning))
	}
	if subWarning != "" {
		warnings = append(warnings, redactor.String(subWarning))
	}
	for _, m := range missingBridges {
		warnings = append(warnings, redactor.String(fmt.Sprintf("configured bridge %q not found in subscription", m)))
	}

	return &StatusSnapshot{
		PID:            os.Getpid(),
		MihomoPID:      proc.PID(),
		SelectedBridge: selected,
		Bridges:        slices.Clone(bridgeStatuses),
		Slots:          slots,
		Warnings:       warnings,
	}, nil
}

// FormatStatus renders StatusSnapshot as human-readable text using GLOSSARY.md domain terminology.
func FormatStatus(st *StatusSnapshot) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Выбранный мост: %s\n", st.SelectedBridge)

	b.WriteString("Мосты:\n")
	if len(st.Bridges) == 0 {
		b.WriteString("  - (мосты не настроены)\n")
	} else {
		for _, br := range st.Bridges {
			if br.Missing {
				fmt.Fprintf(&b, "  - %s: отсутствует в подписке (недоступен, задержка: 0 мс)\n", br.Name)
				continue
			}
			avail := "недоступен"
			if br.Alive {
				avail = "доступен"
			}
			fmt.Fprintf(&b, "  - %s: %s (задержка: %d мс)\n", br.Name, avail, br.DelayMS)
		}
	}

	if len(st.Warnings) > 0 {
		b.WriteString("Предупреждения:\n")
		for _, w := range st.Warnings {
			fmt.Fprintf(&b, "  - %s\n", w)
		}
	}

	b.WriteString("Слоты:\n")
	for _, s := range st.Slots {
		fmt.Fprintf(&b, "  - %s:\n", s.Name)
		fmt.Fprintf(&b, "      Порт: 127.0.0.1:%d\n", s.Port)
		fmt.Fprintf(&b, "      Выходной прокси: %s\n", s.ExitProxy)
		fmt.Fprintf(&b, "      Ожидаемая страна: %s\n", s.ExpectedCountry)
		fmt.Fprintf(&b, "      Состояние: %s\n", formatSlotState(s.State, s.GateOpen))
		if s.BlockReason != "" {
			fmt.Fprintf(&b, "      Причина блокировки слота: %s\n", s.BlockReason)
		}
		if s.GateError != "" {
			fmt.Fprintf(&b, "      Ошибка управления шлюзом слота: %s\n", s.GateError)
		}
		if s.LastCheck.IsZero() {
			b.WriteString("      Последняя проверка: не выполнялась\n")
		} else {
			fmt.Fprintf(&b, "      Последняя проверка: %s\n", s.LastCheck.UTC().Format(time.RFC3339Nano))
		}
		if s.ExitIP != "" {
			fmt.Fprintf(&b, "      Выходной IP: %s\n", s.ExitIP)
		} else {
			b.WriteString("      Выходной IP: -\n")
		}
		b.WriteString("      Сервисы проверки страны:\n")
		if len(s.Services) == 0 {
			b.WriteString("        - (проверка не завершена)\n")
		} else {
			for _, svc := range s.Services {
				var parts []string
				if svc.IP != "" {
					parts = append(parts, "IP="+svc.IP)
				}
				if svc.Country != "" {
					parts = append(parts, "страна="+svc.Country)
				}
				if svc.Error != "" {
					parts = append(parts, "ошибка="+svc.Error)
				}
				if len(parts) == 0 {
					parts = append(parts, "нет данных")
				}
				fmt.Fprintf(&b, "        - %s: %s\n", svc.Service, strings.Join(parts, ", "))
			}
		}
	}

	return b.String()
}

func formatSlotState(state string, gateOpen bool) string {
	switch state {
	case "open":
		return "открыт"
	case "blocked":
		return "блокировка слота"
	case "checking":
		return "проверка"
	default:
		if gateOpen {
			return "открыт"
		}
		return "блокировка слота"
	}
}
