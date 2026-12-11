package upgrade

import (
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"fmt"
	"regexp"
	"strings"

	"github.com/tynvik/sula-bio/internal/bio"
)

// StaticBinaryInfo summarizes verified executable header & Go build metadata
// extracted without EVER executing the candidate binary (SPEC-1.0 §9.5).
type StaticBinaryInfo struct {
	Format        string `json:"format"` // "elf" | "macho" | "pe"
	GoVersion     string `json:"go_version"`
	ModulePath    string `json:"module_path"`
	ModuleVersion string `json:"module_version,omitempty"`
	LDVersion     string `json:"ld_version,omitempty"`
	GOOS          string `json:"goos,omitempty"`
	GOARCH        string `json:"goarch,omitempty"`
}

// goPseudoVersionPattern matches Go VCS pseudo-versions automatically synthesized
// by Go 1.24+ when building from an untagged git commit (e.g.
// v0.0.0-20261211005350-abcdef012345 or v1.2.2-0.20261211005350-c6e2a9d69b50+dirty).
var goPseudoVersionPattern = regexp.MustCompile(`^v\d+\.\d+\.\d+-(?:[0-9A-Za-z.-]+\.)?\d{14}-[0-9a-f]{12}(?:\+dirty)?$`)

func isGoPseudoVersion(v string) bool {
	return goPseudoVersionPattern.MatchString(strings.TrimSpace(v))
}

func extractLDMainVersion(ldflags string) string {
	fields := strings.Fields(ldflags)
	for i := 0; i < len(fields); i++ {
		f := strings.Trim(fields[i], `"'`)
		var kv string
		if f == "-X" && i+1 < len(fields) {
			i++
			kv = strings.Trim(fields[i], `"'`)
		} else if strings.HasPrefix(f, "-X=") {
			kv = strings.Trim(strings.TrimPrefix(f, "-X="), `"'`)
		} else if strings.HasPrefix(f, "-X") && len(f) > 2 {
			kv = strings.Trim(f[2:], `"'`)
		} else {
			continue
		}
		key, val, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if key == "main.version" || strings.HasSuffix(key, "/cmd/sula-bio.version") {
			return strings.TrimSpace(val)
		}
	}
	return ""
}

// VerifyBinaryStaticWithVersion performs VerifyBinaryStatic and additionally
// cross-checks embedded -X main.version ldflags (when present) and tagged
// bi.Main.Version (when neither empty, "(devel)", nor a Go VCS pseudo-version)
// against expectedVersion.
func VerifyBinaryStaticWithVersion(path, targetOS, targetArch, expectedModulePath, expectedVersion string) (StaticBinaryInfo, error) {
	info, err := VerifyBinaryStatic(path, targetOS, targetArch, expectedModulePath)
	if err != nil {
		return StaticBinaryInfo{}, err
	}
	if err := verifyStaticModuleVersion(info, expectedVersion); err != nil {
		return StaticBinaryInfo{}, err
	}
	return info, nil
}

func verifyStaticModuleVersion(info StaticBinaryInfo, expectedVersion string) error {
	exp := NormalizeVersion(expectedVersion)
	if exp == "" {
		return nil
	}
	if ld := strings.TrimSpace(info.LDVersion); ld != "" {
		if NormalizeVersion(ld) != exp {
			return upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Go buildinfo ldflags version mismatch: got %q, want %q", ld, exp))
		}
	}
	got := strings.TrimSpace(info.ModuleVersion)
	if got == "" || got == "(devel)" || isGoPseudoVersion(got) {
		return nil
	}
	if NormalizeVersion(got) != exp {
		return upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Go buildinfo module version mismatch: got %q, want %q", got, exp))
	}
	return nil
}

// VerifyBinaryStatic statically inspects path using debug/elf, debug/macho, or
// debug/pe AND debug/buildinfo.ReadFile without executing the candidate binary.
// Fails closed with E_VERIFY_BINARY_FAILED on header, OS/arch, or Go buildinfo mismatch.
func VerifyBinaryStatic(path, targetOS, targetArch, expectedModulePath string) (StaticBinaryInfo, error) {
	if strings.TrimSpace(path) == "" || targetOS == "" || targetArch == "" {
		return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, "missing binary path or target platform")
	}

	var fmtKind string
	switch targetOS {
	case "linux", "freebsd", "openbsd", "netbsd":
		f, err := elf.Open(path)
		if err != nil {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("candidate is not a valid ELF binary for %s/%s: %v", targetOS, targetArch, err))
		}
		machine := f.Machine
		_ = f.Close()
		if !matchELFArch(machine, targetArch) {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("ELF architecture mismatch: got %v, want %s", machine, targetArch))
		}
		fmtKind = "elf"

	case "darwin":
		f, err := macho.Open(path)
		if err != nil {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("candidate is not a valid Mach-O binary for %s/%s: %v", targetOS, targetArch, err))
		}
		cpu := f.Cpu
		_ = f.Close()
		if !matchMachOArch(cpu, targetArch) {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Mach-O architecture mismatch: got %v, want %s", cpu, targetArch))
		}
		fmtKind = "macho"

	case "windows":
		f, err := pe.Open(path)
		if err != nil {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("candidate is not a valid PE binary for %s/%s: %v", targetOS, targetArch, err))
		}
		machine := f.FileHeader.Machine
		_ = f.Close()
		if !matchPEArch(machine, targetArch) {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("PE architecture mismatch: got 0x%x, want %s", machine, targetArch))
		}
		fmtKind = "pe"

	default:
		return StaticBinaryInfo{}, upgradeError(bio.ErrUnsupportedPlatform, fmt.Sprintf("unsupported target OS %q", targetOS))
	}

	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("candidate lacks valid Go buildinfo: %v", err))
	}
	if strings.TrimSpace(bi.GoVersion) == "" {
		return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, "candidate buildinfo missing GoVersion")
	}

	modPath := strings.TrimSpace(bi.Main.Path)
	if modPath == "" {
		modPath = strings.TrimSpace(bi.Path)
	}
	if expectedModulePath != "" {
		if modPath != expectedModulePath && !strings.HasPrefix(bi.Path, expectedModulePath+"/") && bi.Path != expectedModulePath {
			return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Go buildinfo module mismatch: got %q (path %q), want %q", modPath, bi.Path, expectedModulePath))
		}
	}

	var biOS, biArch, ldVer string
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS":
			biOS = s.Value
		case "GOARCH":
			biArch = s.Value
		case "-ldflags":
			if v := extractLDMainVersion(s.Value); v != "" {
				ldVer = v
			}
		}
	}
	if biOS != "" && biOS != targetOS {
		return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Go buildinfo GOOS mismatch: got %q, want %q", biOS, targetOS))
	}
	if biArch != "" && biArch != targetArch {
		return StaticBinaryInfo{}, upgradeError(bio.ErrVerifyBinaryFailed, fmt.Sprintf("Go buildinfo GOARCH mismatch: got %q, want %q", biArch, targetArch))
	}

	return StaticBinaryInfo{
		Format:        fmtKind,
		GoVersion:     bi.GoVersion,
		ModulePath:    modPath,
		ModuleVersion: strings.TrimSpace(bi.Main.Version),
		LDVersion:     ldVer,
		GOOS:          biOS,
		GOARCH:        biArch,
	}, nil
}

func matchELFArch(m elf.Machine, arch string) bool {
	switch arch {
	case "amd64":
		return m == elf.EM_X86_64
	case "arm64":
		return m == elf.EM_AARCH64
	case "riscv64":
		return m == elf.EM_RISCV
	default:
		return false
	}
}

func matchMachOArch(c macho.Cpu, arch string) bool {
	switch arch {
	case "amd64":
		return c == macho.CpuAmd64
	case "arm64":
		return c == macho.CpuArm64
	default:
		return false
	}
}

func matchPEArch(m uint16, arch string) bool {
	switch arch {
	case "amd64":
		return m == pe.IMAGE_FILE_MACHINE_AMD64
	case "arm64":
		return m == pe.IMAGE_FILE_MACHINE_ARM64
	default:
		return false
	}
}
