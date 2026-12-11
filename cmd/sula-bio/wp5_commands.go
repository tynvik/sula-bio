package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tynvik/sula-bio/internal/bio"
	"github.com/tynvik/sula-bio/internal/bundle"
	"github.com/tynvik/sula-bio/internal/safeexec"
	"github.com/tynvik/sula-bio/internal/store"
	"github.com/tynvik/sula-bio/internal/trust"
)

func (c *cli) resolveTrustTargetPath(hostOnly, forWrite bool) (string, error) {
	if hostOnly {
		userHome, _ := os.UserHomeDir()
		cfgDir := strings.TrimSpace(os.Getenv("SULA_BIO_CONFIG"))
		if cfgDir == "" {
			cfgDir = store.DefaultConfigDir(userHome)
		}
		return filepath.Join(cfgDir, "trust.json"), nil
	}
	var (
		h   *store.Home
		err error
	)
	if forWrite {
		h, _, err = c.bindWrite()
	} else {
		h, _, _, err = c.bindRead()
	}
	if err != nil {
		return "", err
	}
	defer h.Close()
	p := trust.LedgerTrustPath(h)
	if p == "" {
		return "", &bio.Error{Code: bio.ErrInvalidRequest, Message: "ledger has no writable PrivateRoot for trust.json"}
	}
	return p, nil
}

func (c *cli) cmdTrust(args []string) (any, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return nil, usage("usage: sula-bio trust <list|approve|revoke> [flags]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		fs := c.flags("trust list")
		hostOnly := fs.Bool("host", false, "inspect host $SULA_BIO_CONFIG/trust.json instead of ledger PrivateRoot/trust.json")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		tp, err := c.resolveTrustTargetPath(*hostOnly, false)
		if err != nil {
			return nil, err
		}
		items, err := trust.ListTrustItems(tp)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if len(items) == 0 {
			fmt.Fprintf(&b, "no approved trust items in %s\n", tp)
		} else {
			for _, it := range items {
				fmt.Fprintf(&b, "%s  %s  %s  (%s)\n", it.Kind, it.Name, it.Digest, it.ApprovedAt)
			}
		}
		return humanText{b.String(), map[string]any{"path": tp, "items": items}}, nil

	case "approve":
		fs := c.flags("trust approve")
		kind := fs.String("kind", "", "trust item kind: adapter|peer|observer|extra_dir|controller_bootstrap")
		name := fs.String("name", "", "logical name for the approved item")
		filePath := fs.String("file", "", "path to file whose raw bytes are hash-locked")
		value := fs.String("value", "", "literal value to hash-lock (alternative to --file)")
		note := fs.String("note", "", "optional approval note")
		hostOnly := fs.Bool("host", false, "write approval into host $SULA_BIO_CONFIG/trust.json")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*kind) == "" || strings.TrimSpace(*name) == "" {
			return nil, usage("usage: sula-bio trust approve --kind KIND --name NAME (--file PATH | --value STR) [--host]")
		}
		var raw []byte
		if strings.TrimSpace(*filePath) != "" {
			b, err := store.ReadRegular(*filePath)
			if err != nil {
				return nil, err
			}
			raw = b
		} else if *value != "" {
			raw = []byte(*value)
		} else {
			return nil, usage("trust approve requires --file or --value")
		}
		tp, err := c.resolveTrustTargetPath(*hostOnly, true)
		if err != nil {
			return nil, err
		}
		item, err := trust.ApproveTrustItem(tp, *kind, *name, raw, *note, time.Now().UTC())
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("approved %s %s (%s) in %s\n", item.Kind, item.Name, item.Digest, tp), item}, nil

	case "revoke":
		fs := c.flags("trust revoke")
		kind := fs.String("kind", "", "optional kind filter")
		target := fs.String("target", "", "item name or sha256:<64hex> digest to revoke")
		hostOnly := fs.Bool("host", false, "modify host $SULA_BIO_CONFIG/trust.json")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*target) == "" {
			return nil, usage("usage: sula-bio trust revoke --target NAME|DIGEST [--kind KIND] [--host]")
		}
		tp, err := c.resolveTrustTargetPath(*hostOnly, true)
		if err != nil {
			return nil, err
		}
		removed, err := trust.RevokeTrustItem(tp, *kind, *target)
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("revoked %d trust item(s) matching %q from %s\n", removed, *target, tp), map[string]any{"removed": removed, "path": tp}}, nil

	default:
		return nil, usage("usage: sula-bio trust <list|approve|revoke> [flags]")
	}
}

func (c *cli) cmdControllers(args []string) (any, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return nil, usage("usage: sula-bio controllers <status|bootstrap|rotate|revoke|endorse> [flags]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "status":
		fs := c.flags("controllers status")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		h, _, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		st, err := trust.EvaluateControllers(h, cfg)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "controllers: enabled=%t source=%s threshold=%d active=%d revoked=%d endorsements=%d\n",
			st.Enabled, st.Source, st.Threshold, len(st.ActiveKeys), len(st.Revoked), len(st.Endorsements))
		for _, k := range st.ActiveKeys {
			fmt.Fprintf(&b, "  active: %s\n", k)
		}
		if st.NextDigest != "" {
			fmt.Fprintf(&b, "  next_digest: %s\n", st.NextDigest)
		}
		return humanText{b.String(), st}, nil

	case "bootstrap":
		fs := c.flags("controllers bootstrap")
		pubFiles := fs.String("pubkeys", "", "comma-separated paths to OpenSSH .pub files")
		threshold := fs.Int("threshold", 1, "signature threshold (>=1)")
		nextDigest := fs.String("next-digest", "", "pre-rotation next_digest (sha256:<64hex>)")
		requireFIDO := fs.Bool("require-fido", false, "require FIDO sk-ssh-ed25519 keys for standing laws")
		approveLocal := fs.Bool("approve", false, "explicitly approve bootstrap in PrivateRoot/trust.json")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		fps, pkMap, err := loadSSHPubKeyFiles(splitList(*pubFiles))
		if err != nil {
			return nil, err
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		w, err := trust.BootstrapControllers(ctx, h, cfg, trust.BootstrapOptions{
			Keys:               fps,
			PubKeys:            pkMap,
			Threshold:          *threshold,
			NextDigest:         *nextDigest,
			RequireFIDOForLaws: *requireFIDO,
			ApproveLocal:       *approveLocal,
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("bootstrapped controllers (%s, %d key(s), threshold=%d)\n", w.EventHash, len(fps), *threshold), w}, nil

	case "rotate":
		fs := c.flags("controllers rotate")
		newPubFiles := fs.String("new-pubkeys", "", "comma-separated paths to next OpenSSH .pub files")
		newThreshold := fs.Int("new-threshold", 1, "new threshold")
		newNextDigest := fs.String("new-next-digest", "", "next pre-rotation digest (sha256:<64hex>)")
		signKeys := fs.String("sign-keys", "", "comma-separated paths to active controller SSH private key files (signed via ssh-keygen)")
		requireFIDO := fs.Bool("require-fido", false, "require FIDO sk-ssh-ed25519 keys for standing laws")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		newFPs, newPKs, err := loadSSHPubKeyFiles(splitList(*newPubFiles))
		if err != nil {
			return nil, err
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		keyPaths := splitList(*signKeys)
		w, err := trust.RotateControllers(ctx, h, cfg, trust.RotateOptions{
			NewKeys:            newFPs,
			NewPubKeys:         newPKs,
			NewThreshold:       *newThreshold,
			NewNextDigest:      *newNextDigest,
			RequireFIDOForLaws: *requireFIDO,
			Sign:               sshKeygenSignControllerFunc(ctx, keyPaths),
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("rotated controllers (%s, %d key(s), threshold=%d)\n", w.EventHash, len(newFPs), *newThreshold), w}, nil

	case "revoke":
		fs := c.flags("controllers revoke")
		keyFP := fs.String("key", "", "revoked controller fingerprint SHA256:...")
		honored := fs.String("honored", "", "comma-separated sha256:<64hex> record seals to permanently honor")
		reason := fs.String("reason", "rotation", "reason_class: departure|compromise|rotation")
		signKeys := fs.String("sign-keys", "", "comma-separated paths to remaining active controller SSH key files")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*keyFP) == "" {
			return nil, usage("usage: sula-bio controllers revoke --key SHA256:... --sign-keys PATH [--honored SEAL,...] [--reason departure|compromise|rotation]")
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		w, err := trust.RevokeController(ctx, h, cfg, trust.RevokeOptions{
			Key:          *keyFP,
			HonoredSeals: splitList(*honored),
			ReasonClass:  *reason,
			Sign:         sshKeygenSignControllerFunc(ctx, splitList(*signKeys)),
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("revoked controller %s (%s)\n", *keyFP, w.EventHash), w}, nil

	case "endorse":
		fs := c.flags("controllers endorse")
		targetSeal := fs.String("seal", "", "record seal (sha256:<64hex>) to endorse")
		note := fs.String("note", "", "optional endorsement note")
		signKeys := fs.String("sign-keys", "", "comma-separated paths to active controller SSH key files")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*targetSeal) == "" {
			return nil, usage("usage: sula-bio controllers endorse --seal sha256:... --sign-keys PATH [--note TEXT]")
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		w, err := trust.EndorseRecord(ctx, h, cfg, trust.EndorseOptions{
			TargetSeal: *targetSeal,
			Note:       *note,
			Sign:       sshKeygenSignControllerFunc(ctx, splitList(*signKeys)),
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("endorsed seal %s (%s)\n", *targetSeal, w.EventHash), w}, nil

	default:
		return nil, usage("usage: sula-bio controllers <status|bootstrap|rotate|revoke|endorse> [flags]")
	}
}

func (c *cli) cmdBundle(args []string) (any, error) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		return nil, usage("usage: sula-bio bundle <export|import> [flags]")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "export":
		fs := c.flags("bundle export")
		outPath := fs.String("out", "", "output .tar or .tar.gz bundle path")
		includeSessions := fs.Bool("include-sessions", false, "include Session-Cabin .jsonl files")
		compress := fs.Bool("compress", false, "wrap POSIX ustar archive in transport gzip (.tar.gz)")
		signKey := fs.String("sign-key", "", "optional SSH private key path to sign MANIFEST.sig via ssh-keygen")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*outPath) == "" {
			return nil, usage("usage: sula-bio bundle export --out FILE [--include-sessions] [--compress] [--sign-key SSHKEY]")
		}
		h, _, _, err := c.bindRead()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		opts := bundle.ExportOptions{
			OutPath:         *outPath,
			IncludeSessions: *includeSessions,
			Compress:        *compress,
		}
		if strings.TrimSpace(*signKey) != "" {
			keyPath := strings.TrimSpace(*signKey)
			pubRaw, err := os.ReadFile(keyPath + ".pub")
			if err != nil {
				return nil, fmt.Errorf("read %s.pub for signer fingerprint: %w", keyPath, err)
			}
			fp, _, _, err := trust.SSHKeyFingerprint(string(pubRaw))
			if err != nil {
				return nil, err
			}
			opts.Signer = fp
			opts.SignFunc = func(digest string) (string, string, error) {
				sig, err := trust.SignWithSSHKeygen(ctx, safeexec.SystemRunner{}, keyPath, []byte(digest), trust.NamespaceBundle)
				return sig, fp, err
			}
		}
		res, err := bundle.Export(ctx, h, cfg, opts)
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("exported bundle %s (%d members, digest=%s, signed=%t)\n", res.OutPath, res.MemberCount, res.BundleDigest, res.Signed), res}, nil

	case "import":
		fs := c.flags("bundle import")
		inPath := fs.String("in", "", "input .tar or .tar.gz bundle path")
		pubkeyFile := fs.String("pubkey", "", "optional OpenSSH .pub file to verify MANIFEST.sig")
		requireSig := fs.Bool("require-signature", false, "require valid MANIFEST.sig signature")
		dryRun := fs.Bool("dry-run", false, "verify bundle without writing to ledger")
		if err := c.parse(fs, rest); err != nil {
			return nil, err
		}
		if strings.TrimSpace(*inPath) == "" {
			return nil, usage("usage: sula-bio bundle import --in FILE [--pubkey PUBFILE] [--require-signature] [--dry-run]")
		}
		pubkeys := map[string]string{}
		if strings.TrimSpace(*pubkeyFile) != "" {
			_, pkm, err := loadSSHPubKeyFiles([]string{*pubkeyFile})
			if err != nil {
				return nil, err
			}
			pubkeys = pkm
		}
		h, _, err := c.bindWrite()
		if err != nil {
			return nil, err
		}
		defer h.Close()
		cfg, err := bio.OpenConfig(h)
		if err != nil {
			return nil, err
		}
		ctx, cancel := c.timeoutCtx()
		defer cancel()
		res, err := bundle.Import(ctx, h, cfg, bundle.ImportOptions{
			InPath:           *inPath,
			RequireSignature: *requireSig,
			PubKeys:          pubkeys,
			DryRun:           *dryRun,
		})
		if err != nil {
			return nil, err
		}
		return humanText{fmt.Sprintf("imported bundle (%d checked, %d added, %d skipped, sig_verified=%t)\n", res.MembersChecked, res.Added, res.SkippedExisting, res.SignatureVerified), res}, nil

	default:
		return nil, usage("usage: sula-bio bundle <export|import> [flags]")
	}
}

func loadSSHPubKeyFiles(paths []string) ([]string, map[string]string, error) {
	if len(paths) == 0 {
		return nil, nil, usage("at least one OpenSSH public key file is required")
	}
	fps := make([]string, 0, len(paths))
	pks := make(map[string]string, len(paths))
	for _, p := range paths {
		raw, err := os.ReadFile(strings.TrimSpace(p))
		if err != nil {
			return nil, nil, err
		}
		line := strings.TrimSpace(string(raw))
		fp, _, _, err := trust.SSHKeyFingerprint(line)
		if err != nil {
			return nil, nil, err
		}
		fps = append(fps, fp)
		pks[fp] = line
	}
	return fps, pks, nil
}

func sshKeygenSignControllerFunc(ctx context.Context, keyPaths []string) trust.SignFunc {
	return func(eventHash string) (map[string]string, error) {
		sigs := make(map[string]string, len(keyPaths))
		runner := safeexec.SystemRunner{}
		for _, kp := range keyPaths {
			kp = strings.TrimSpace(kp)
			if kp == "" {
				continue
			}
			pubRaw, err := os.ReadFile(kp + ".pub")
			if err != nil {
				return nil, fmt.Errorf("read %s.pub: %w", kp, err)
			}
			fp, _, _, err := trust.SSHKeyFingerprint(string(pubRaw))
			if err != nil {
				return nil, err
			}
			sig, err := trust.SignWithSSHKeygen(ctx, runner, kp, []byte(eventHash), trust.NamespaceController)
			if err != nil {
				return nil, err
			}
			sigs[fp] = sig
		}
		return sigs, nil
	}
}
