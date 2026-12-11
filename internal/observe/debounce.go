package observe

import (
	"context"
	"maps"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/store"
)

type pendingField struct {
	Value      string    `json:"value"`
	Present    bool      `json:"present"`
	Seen       int       `json:"seen"`
	First      time.Time `json:"first"`
	Window     time.Time `json:"window"`
	Flips      int       `json:"flips"`
	Suppressed time.Time `json:"suppressed_until,omitempty"`
}
type debounceResult struct {
	groups  map[string]Group
	changes []Change
}

func volatility(key string) string {
	switch key {
	case "host.hostname", "git.branch", "git.head":
		return "volatile"
	}
	if strings.Contains(key, "free_bucket") || strings.HasPrefix(key, "host.listen.") {
		return "volatile"
	}
	return "stable"
}
func debounce(ctx context.Context, h *store.Home, cfg bio.ConfigV3, before, after map[string]Group, changes []Change, now time.Time, flush bool) (debounceResult, error) {
	state := map[string]pendingField{}
	_ = readCache(h, "debounce.json", &state)
	if state == nil {
		state = map[string]pendingField{}
	}
	groups := maps.Clone(after)
	for name, afterGroup := range groups {
		group := afterGroup
		if !group.Complete {
			continue
		}
		group.Values = maps.Clone(group.Values)
		if group.Values == nil {
			group.Values = map[string]string{}
		}
		candidates := map[string]bool{}
		for key := range group.Values {
			candidates[key] = true
		}
		for key := range before[name].Values {
			candidates[key] = true
		}
		for key := range candidates {
			current, present := group.Values[key]
			old, existed := before[name].Values[key]
			level := volatility(key)
			override := cfg.Policy.FieldOverrides[key]
			if override == "transient" || override == "volatile" && level == "stable" {
				level = override
			}
			if level == "transient" {
				delete(group.Values, key)
				continue
			}
			if level == "stable" || flush || before == nil {
				delete(state, key)
				continue
			}
			if current == old && present == existed {
				if f, ok := state[key]; ok && f.Seen > 0 {
					f.Seen = 0
					if now.Sub(f.Window) > 24*time.Hour {
						f.Window, f.Flips = now, 0
					}
					f.Flips++
					if f.Flips >= 3 {
						f.Suppressed = now.Add(24 * time.Hour)
					}
					state[key] = f
				}
				continue
			}
			f := state[key]
			if now.Sub(f.Window) > 24*time.Hour {
				f.Window, f.Flips = now, 0
			}
			if f.Value != current || f.Present != present || f.Seen == 0 {
				f.Value, f.Present, f.Seen, f.First = current, present, 1, now
			} else {
				f.Seen++
			}
			if f.Seen >= 2 && now.Sub(f.First) >= 10*time.Minute && !now.Before(f.Suppressed) {
				f.Seen = 0
			} else if existed {
				group.Values[key] = old
			} else {
				delete(group.Values, key)
			}
			state[key] = f
		}
		groups[name] = group
	}
	if err := ctx.Err(); err != nil {
		return debounceResult{}, err
	}
	if err := writeCache(h, "debounce.json", state); err != nil {
		return debounceResult{}, err
	}
	merged, accepted := DiffGroups(before, groups)
	return debounceResult{merged, accepted}, nil
}
