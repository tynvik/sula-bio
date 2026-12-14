package observe

import (
	"context"
	"runtime"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type refreshState struct {
	LastAttempt time.Time `json:"last_attempt"`
}

func MaybeRefresh(ctx context.Context, s *bio.Service, path, userHome string, cfg bio.ConfigV3) (string, error) {
	if cfg.SchemaVersion != bio.CurrentSchema || cfg.RoleKind == "backup_readonly" || !cfg.Policy.ReadRefresh {
		return "skipped:readonly", nil
	}
	dry, err := store.OpenHome(path, false, userHome)
	if err != nil {
		return "skipped:offline", nil
	}
	if !dry.PotentiallyWritable() {
		dry.Close()
		return "skipped:readonly", nil
	}
	var state refreshState
	_ = readCache(dry, "refresh.json", &state)
	dry.Close()
	now := time.Now().UTC()
	if now.Sub(state.LastAttempt) < time.Duration(cfg.Policy.RefreshCooldown)*time.Second {
		return "skipped:cooldown", nil
	}
	refreshTimeout := 800 * time.Millisecond
	if runtime.GOOS == "windows" {
		refreshTimeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, refreshTimeout)
	defer cancel()
	home, err := store.OpenHome(path, true, userHome)
	if err != nil {
		return "skipped:readonly", nil
	}
	defer home.Close()
	allowed := false
	acquired, err := home.TryUpdate(ctx, func(_ *store.Tx) error {
		var latest refreshState
		_ = readCache(home, "refresh.json", &latest)
		if now.Sub(latest.LastAttempt) < time.Duration(cfg.Policy.RefreshCooldown)*time.Second {
			return nil
		}
		if err := writeCache(home, "refresh.json", refreshState{LastAttempt: now}); err != nil {
			return err
		}
		allowed = true
		return nil
	})
	if err != nil {
		return "skipped:cache", nil
	}
	if !acquired {
		return "skipped:busy", nil
	}
	if !allowed {
		return "skipped:cooldown", nil
	}
	result, err := ObserveSubject(ctx, s, home, cfg, true, false, true)
	if ctx.Err() != nil {
		return "skipped:timeout", nil
	}
	if err != nil {
		return "skipped:sample", nil
	}
	return result.Refresh, nil
}
