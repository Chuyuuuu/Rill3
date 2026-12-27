package gui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var errPickerUnavailable = errors.New("native file picker unavailable")

type guiPrefs struct {
	ConfigPath    string      `json:"config_path,omitempty"`
	ActiveNode    string      `json:"active_node,omitempty"`
	DarkTheme     *bool       `json:"dark_theme,omitempty"`
	IgnoredUpdate string      `json:"ignored_update,omitempty"`
	Settings      AppSettings `json:"settings"`
}

func rillConfigDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "."
	}
	return filepath.Join(home, ".config", "rill")
}

func prefsFilePath() string {
	return filepath.Join(rillConfigDir(), "gui-prefs.json")
}

func loadGUIPrefs() (guiPrefs, bool) {
	raw, err := os.ReadFile(prefsFilePath())
	if err != nil {
		return guiPrefs{}, false
	}
	var p guiPrefs
	if err := json.Unmarshal(raw, &p); err != nil {
		return guiPrefs{}, false
	}
	return p, true
}

func saveGUIPrefs(p guiPrefs) error {
	dir := rillConfigDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dst := prefsFilePath()
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0600)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func expandHomePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") || p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
