package capture

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

// TimerArtifact describes one generated non-daemon OS scheduled task file
// (running `sula-bio harvest --due` hourly; never a persistent daemon).
type TimerArtifact struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    uint32 `json:"mode"`
}

// TimerPlan holds the platform-specific non-daemon scheduled task definition.
type TimerPlan struct {
	OS          string          `json:"os"`
	Mechanism   string          `json:"mechanism"` // "launchd" | "systemd-user" | "schtasks"
	BinaryPath  string          `json:"binary_path"`
	Command     string          `json:"command"`
	Artifacts   []TimerArtifact `json:"artifacts"`
	InstallHint string          `json:"install_hint"`
	Installed   bool            `json:"installed"`
}

// BuildTimerPlan builds non-daemon hourly scheduled timer definitions for targetOS
// ("darwin", "linux", "windows"; empty defaults to runtime.GOOS) without mutating
// any system state.
func BuildTimerPlan(targetOS, binaryPath, userHome string) (TimerPlan, error) {
	if strings.TrimSpace(targetOS) == "" {
		targetOS = runtime.GOOS
	}
	if strings.TrimSpace(binaryPath) == "" {
		if exe, err := os.Executable(); err == nil && exe != "" {
			binaryPath = exe
		} else {
			binaryPath = "sula-bio"
		}
	}
	if strings.TrimSpace(userHome) == "" {
		if uh, err := os.UserHomeDir(); err == nil {
			userHome = uh
		}
	}

	switch targetOS {
	case "darwin":
		plistPath := filepath.Join(userHome, "Library", "LaunchAgents", "io.sula-bio.harvest.plist")
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.sula-bio.harvest</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>--timeout</string>
    <string>5m</string>
    <string>harvest</string>
    <string>--due</string>
  </array>
  <key>StartInterval</key>
  <integer>3600</integer>
  <key>TimeOut</key>
  <integer>300</integer>
  <key>RunAtLoad</key>
  <false/>
  <key>KeepAlive</key>
  <false/>
  <key>ProcessType</key>
  <string>Background</string>
</dict>
</plist>
`, xmlEscape(binaryPath))
		return TimerPlan{
			OS:         "darwin",
			Mechanism:  "launchd",
			BinaryPath: binaryPath,
			Command:    binaryPath + " --timeout 5m harvest --due",
			Artifacts: []TimerArtifact{
				{Path: plistPath, Content: plist, Mode: 0o644},
			},
			InstallHint: "launchctl bootstrap gui/$(id -u) " + plistPath,
		}, nil

	case "linux":
		unitDir := filepath.Join(userHome, ".config", "systemd", "user")
		servicePath := filepath.Join(unitDir, "sula-bio-harvest.service")
		timerPath := filepath.Join(unitDir, "sula-bio-harvest.timer")
		service := fmt.Sprintf(`[Unit]
Description=Sula Bio non-daemon session harvest (Standard 1.0)

[Service]
Type=oneshot
TimeoutStartSec=5min
ExecStart=%s --timeout 5m harvest --due
`, binaryPath)
		timer := `[Unit]
Description=Hourly Sula Bio non-daemon session harvest timer

[Timer]
OnCalendar=hourly
AccuracySec=15min
Persistent=true
RandomizedDelaySec=120

[Install]
WantedBy=timers.target
`
		return TimerPlan{
			OS:         "linux",
			Mechanism:  "systemd-user",
			BinaryPath: binaryPath,
			Command:    binaryPath + " --timeout 5m harvest --due",
			Artifacts: []TimerArtifact{
				{Path: servicePath, Content: service, Mode: 0o644},
				{Path: timerPath, Content: timer, Mode: 0o644},
			},
			InstallHint: "systemctl --user daemon-reload && systemctl --user enable --now sula-bio-harvest.timer",
		}, nil

	case "windows":
		taskDir := filepath.Join(userHome, "AppData", "Roaming", "sula-bio", "timer")
		xmlPath := filepath.Join(taskDir, "sula-bio-harvest.xml")
		xmlDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <TimeTrigger>
      <Repetition>
        <Interval>PT1H</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--timeout 5m harvest --due</Arguments>
    </Exec>
  </Actions>
</Task>
`, xmlEscape(binaryPath))
		return TimerPlan{
			OS:         "windows",
			Mechanism:  "schtasks",
			BinaryPath: binaryPath,
			Command:    fmt.Sprintf(`"%s" --timeout 5m harvest --due`, binaryPath),
			Artifacts: []TimerArtifact{
				{Path: xmlPath, Content: xmlDoc, Mode: 0o644},
			},
			InstallHint: fmt.Sprintf(`schtasks /Create /TN "SulaBioHarvest" /SC HOURLY /TR "\"%s\" --timeout 5m harvest --due" /F`, binaryPath),
		}, nil

	default:
		// Portable cron fallback for *BSD.
		cronPath := filepath.Join(userHome, ".config", "sula-bio", "harvest.cron")
		cronLine := fmt.Sprintf("0 * * * * %s --timeout 5m harvest --due\n", binaryPath)
		return TimerPlan{
			OS:         targetOS,
			Mechanism:  "cron",
			BinaryPath: binaryPath,
			Command:    binaryPath + " --timeout 5m harvest --due",
			Artifacts: []TimerArtifact{
				{Path: cronPath, Content: cronLine, Mode: 0o644},
			},
			InstallHint: "crontab -l 2>/dev/null; cat " + cronPath,
		}, nil
	}
}

// WriteTimerPlan writes the generated non-daemon timer artifact files to disk
// (without registering live OS schedulers unless caller runs InstallHint).
func WriteTimerPlan(plan *TimerPlan) error {
	if plan == nil || len(plan.Artifacts) == 0 {
		return &bio.Error{Code: bio.ErrInvalidRequest, Message: "empty timer plan"}
	}
	for _, a := range plan.Artifacts {
		if err := os.MkdirAll(filepath.Dir(a.Path), 0o755); err != nil {
			return err
		}
		if err := store.WriteFileAtomic(a.Path, []byte(a.Content), os.FileMode(a.Mode)); err != nil {
			return err
		}
	}
	plan.Installed = true
	return nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}
