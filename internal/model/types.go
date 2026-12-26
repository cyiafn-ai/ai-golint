package model

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Severity classifies a diagnostic into hard-fail ERROR or justify-or-delete CHALLENGE.
type Severity string

const (
	SeverityError     Severity = "ERROR"
	SeverityChallenge Severity = "CHALLENGE"
)

// Mode controls diff-locality strictness.
type Mode string

const (
	ModeAuto     Mode = "auto"
	ModeFix      Mode = "fix"
	ModeFeat     Mode = "feat"
	ModeRefactor Mode = "refactor"
)

// Tier controls which analysis passes run.
type Tier string

const (
	TierFast   Tier = "fast"
	TierVerify Tier = "verify"
	TierDeep   Tier = "deep"
	TierAll    Tier = "all"
)

// Format controls diagnostic output formatting.
type Format string

const (
	FormatAgent Format = "agent"
	FormatText  Format = "text"
	FormatJSON  Format = "json"
)

// Finding is a single actionable diagnostic emitted by a check.
type Finding struct {
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Rule       string   `json:"rule"`
	Severity   Severity `json:"severity"`
	Why        string   `json:"why"`
	Suggestion string   `json:"suggestion"`
	Suppressed bool     `json:"suppressed,omitempty"`
	AllowNote  string   `json:"allow_note,omitempty"`
}

// Config holds optional user/project configuration.
type Config struct {
	Disable        []string `json:"disable"`
	PluginPackages []string `json:"plugin_packages"`
	MaxTestMs      int      `json:"max_test_ms"`
	MaxMutants     int      `json:"max_mutants"`
	BinaryPkg      string   `json:"binary_pkg"`
}

// DefaultConfig returns sensible defaults.
func DefaultConfig() Config {
	return Config{
		MaxTestMs:  200,
		MaxMutants: 40,
	}
}

// IsDisabled reports whether ruleID is disabled in configuration.
func (c Config) IsDisabled(ruleID string) bool {
	for _, r := range c.Disable {
		if strings.TrimSpace(r) == ruleID {
			return true
		}
	}
	return false
}

// IsPluginPackage reports whether pkgPath matches any configured plugin package prefix.
func (c Config) IsPluginPackage(pkgPath string) bool {
	for _, prefix := range c.PluginPackages {
		p := strings.TrimSpace(prefix)
		if p == "" {
			continue
		}
		if pkgPath == p || strings.HasSuffix(pkgPath, "/"+p) || strings.Contains(pkgPath, "/"+p+"/") {
			return true
		}
	}
	return false
}

// LoadConfig loads a minimal JSON or simple YAML config file without external dependencies.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return cfg, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse JSON config %s: %w", path, err)
		}
		if cfg.MaxTestMs <= 0 {
			cfg.MaxTestMs = 200
		}
		if cfg.MaxMutants <= 0 {
			cfg.MaxMutants = 40
		}
		return cfg, nil
	}
	parseSimpleYAML(trimmed, &cfg)
	return cfg, nil
}

func parseSimpleYAML(src string, cfg *Config) {
	var currentList string
	for _, rawLine := range strings.Split(src, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.HasPrefix(line, "- ") {
			item := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "- ")), `"'`)
			switch currentList {
			case "disable":
				if item != "" {
					cfg.Disable = append(cfg.Disable, item)
				}
			case "plugin_packages":
				if item != "" {
					cfg.PluginPackages = append(cfg.PluginPackages, item)
				}
			}
			continue
		}
		currentList = ""
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "disable":
			if val == "" {
				currentList = "disable"
			} else {
				cfg.Disable = append(cfg.Disable, parseInlineList(val)...)
			}
		case "plugin_packages":
			if val == "" {
				currentList = "plugin_packages"
			} else {
				cfg.PluginPackages = append(cfg.PluginPackages, parseInlineList(val)...)
			}
		case "binary_pkg":
			cfg.BinaryPkg = strings.Trim(val, `"'`)
		case "max_test_ms":
			var n int
			if _, err := fmt.Sscanf(val, "%d", &n); err == nil && n > 0 {
				cfg.MaxTestMs = n
			}
		case "max_mutants":
			var n int
			if _, err := fmt.Sscanf(val, "%d", &n); err == nil && n > 0 {
				cfg.MaxMutants = n
			}
		}
	}
}

func parseInlineList(val string) []string {
	val = strings.TrimSpace(val)
	val = strings.TrimPrefix(val, "[")
	val = strings.TrimSuffix(val, "]")
	if strings.TrimSpace(val) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(val, ",") {
		item := strings.Trim(strings.TrimSpace(part), `"'`)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// ParseMode validates a mode string.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ModeAuto:
		return ModeAuto, nil
	case ModeFix:
		return ModeFix, nil
	case ModeFeat:
		return ModeFeat, nil
	case ModeRefactor:
		return ModeRefactor, nil
	default:
		return "", fmt.Errorf("invalid --mode %q (expected auto|fix|feat|refactor)", s)
	}
}

// ParseTier validates a tier string.
func ParseTier(s string) (Tier, error) {
	switch Tier(strings.ToLower(strings.TrimSpace(s))) {
	case "", TierFast:
		return TierFast, nil
	case TierVerify:
		return TierVerify, nil
	case TierDeep, TierAll:
		return TierDeep, nil
	default:
		return "", fmt.Errorf("invalid --tier %q (expected fast|verify|deep|all)", s)
	}
}

// ParseFormat validates a format string.
func ParseFormat(s string) (Format, error) {
	switch Format(strings.ToLower(strings.TrimSpace(s))) {
	case "", FormatAgent:
		return FormatAgent, nil
	case FormatText:
		return FormatText, nil
	case FormatJSON:
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("invalid --format %q (expected agent|text|json)", s)
	}
}
