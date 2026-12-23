package bio

import (
	"context"

	"github.com/tynvik/sula-bio/internal/store"
)

// Hydration holds the outcome of BindVerifiedHydrated's config hydration step:
// either a cold-loaded LoadedLedger OR a verified hot SBWS01 SkeletonView
// (strictly one non-nil).
type Hydration struct {
	Ledger           *LoadedLedger // Cold path
	Skeleton         *SkeletonView // Hot path; strictly one of Ledger/Skeleton is non-nil
	Listing          *LedgerListing
	Root             StateRoot
	Cacheable        bool
	SkeletonWasValid bool // True when an already-valid skeleton matched state_root+scope (avoids redundant rewrite on focus/>2000 cold fallback)
}

// ConfigHydrator abstracts config hydration during BindVerifiedHydrated so
// callers can hydrate real tenant/name/lifecycle/anchors/topics via SBWS01
// ConfigRefs (O(1) pread) when a verified skeleton matches state_root, falling
// back seamlessly to cold LoadLedger on miss, corruption, or scope mismatch.
type ConfigHydrator interface {
	Hydrate(ctx context.Context, h *store.Home, cfg *ConfigV3) (*Hydration, error)
}

// LedgerHydrator is the cold-only ConfigHydrator backed by HydrateConfigLoaded.
type LedgerHydrator struct{}

func (LedgerHydrator) Hydrate(ctx context.Context, h *store.Home, cfg *ConfigV3) (*Hydration, error) {
	led, err := HydrateConfigLoaded(ctx, h, cfg)
	if err != nil {
		return nil, err
	}
	return &Hydration{Ledger: led}, nil
}
