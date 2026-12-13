//go:build windows

package safeexec

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	winCreateNewProcessGroup        = 0x00000200
	winFileAttrReparsePoint         = 0x0400
	winSEFileObject                 = 1
	winOwnerSecurityInfo            = 0x00000001
	winDACLSecurityInfo             = 0x00000004
	winAclSizeInformation           = 2
	winAccessAllowedAceType         = 0
	winAccessDeniedAceType          = 1
	winAccessAllowedObjectAceType   = 5
	winAccessDeniedObjectAceType    = 6
	winAccessAllowedCallbackAceType = 9
	winAccessAllowedCallbackObjType = 11
	winInheritOnlyAceFlag           = 0x08
	winFileDeleteChildMask          = 0x00000040
	winFileWriteAccessMask          = 0x00000002 | 0x00000004 | 0x00000010 | 0x00000100 | 0x00010000 | 0x00040000 | 0x00080000 | 0x40000000 | 0x10000000
	winDirWriteAccessMask           = winFileWriteAccessMask | winFileDeleteChildMask
	// Drive root (e.g. C:\): block deleting/replacing protected subdirectories (Windows,
	// Program Files) and block taking ownership/DACL control, without falsely rejecting
	// standard Windows runner C:\ ACEs that allow creating unrelated sibling folders.
	winDriveRootWriteAccessMask = winFileDeleteChildMask | 0x00010000 | 0x00040000 | 0x00080000 | 0x10000000
)

var (
	modKernel32SafeExec      = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemWindowsDirW = modKernel32SafeExec.NewProc("GetSystemWindowsDirectoryW")
	modAdvapi32SafeExec      = syscall.NewLazyDLL("advapi32.dll")
	procGetNamedSecInfoW     = modAdvapi32SafeExec.NewProc("GetNamedSecurityInfoW")
	procGetAclInformation    = modAdvapi32SafeExec.NewProc("GetAclInformation")
	procGetAce               = modAdvapi32SafeExec.NewProc("GetAce")
)

type winAclSizeInfo struct {
	AceCount      uint32
	AclBytesInUse uint32
	AclBytesFree  uint32
}

type winAccessAllowedAceHeader struct {
	AceType  byte
	AceFlags byte
	AceSize  uint16
	Mask     uint32
}

// windowsSystemDir queries Win32 GetSystemWindowsDirectoryW strictly without
// trusting parent-controllable environment variables (S0-3).
func windowsSystemDir() (string, error) {
	buf := make([]uint16, 260)
	n, _, callErr := procGetSystemWindowsDirW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || int(n) >= len(buf) {
		return "", fmt.Errorf("GetSystemWindowsDirectoryW failed: %v", callErr)
	}
	s := strings.TrimSpace(syscall.UTF16ToString(buf[:n]))
	if s == "" || !filepath.IsAbs(s) || len(s) < 3 || !isASCIIAlphaByte(s[0]) || s[1] != ':' {
		return "", fmt.Errorf("GetSystemWindowsDirectoryW returned invalid path %q", s)
	}
	return filepath.Clean(s), nil
}

func defaultWorkDir() string {
	if winDir, err := windowsSystemDir(); err == nil {
		return winDir
	}
	return `C:\Windows`
}

func validVerifyBinaryMode(_ os.FileInfo) bool {
	// OpVerifyBinary is disabled; upgrade verifies binaries statically without execution.
	return false
}

func windowsForbiddenDirs() []string {
	var dirs []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		dirs = append(dirs, filepath.Clean(d))
		if r, err := filepath.EvalSymlinks(d); err == nil && r != "" {
			dirs = append(dirs, filepath.Clean(r))
		}
	}
	add(os.TempDir())
	add(os.Getenv("TEMP"))
	add(os.Getenv("TMP"))
	if cwd, err := os.Getwd(); err == nil {
		add(cwd)
	}
	return dirs
}

// trustedProgramFilesRoots derives protected Program Files roots strictly from
// the Win32 GetSystemWindowsDirectoryW system drive (NEVER env vars, S0-3).
func trustedProgramFilesRoots(winDir string) []string {
	sysDrive := filepath.VolumeName(winDir)
	if sysDrive == "" {
		return nil
	}
	return dedupeWinDirs([]string{
		filepath.Join(sysDrive+`\`, "Program Files"),
		filepath.Join(sysDrive+`\`, "Program Files (x86)"),
	})
}

func dedupeWinDirs(in []string) []string {
	seen := make(map[string]bool, len(in))
	var out []string
	for _, d := range in {
		d = strings.TrimSpace(d)
		if d == "" || !filepath.IsAbs(d) {
			continue
		}
		clean := filepath.Clean(d)
		key := strings.ToLower(clean)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, clean)
	}
	return out
}

func trustedDirsForWindowsTool(tool, winDir string) []string {
	sys32 := filepath.Join(winDir, "System32")
	pfRoots := trustedProgramFilesRoots(winDir)
	var dirs []string
	switch strings.ToLower(strings.TrimSuffix(tool, ".exe")) {
	case "git":
		for _, pf := range pfRoots {
			dirs = append(dirs,
				filepath.Join(pf, "Git", "cmd"),
				filepath.Join(pf, "Git", "bin"),
				filepath.Join(pf, "Git", "mingw64", "bin"),
				filepath.Join(pf, "Git", "usr", "bin"),
			)
		}
	case "ssh-keygen":
		dirs = append(dirs, filepath.Join(sys32, "OpenSSH"))
		for _, pf := range pfRoots {
			dirs = append(dirs,
				filepath.Join(pf, "OpenSSH"),
				filepath.Join(pf, "Git", "usr", "bin"),
			)
		}
	case "python3", "python":
		// No broad env/glob directory scanning for Python (S0-3); explicit SULA_BIO_PYTHON
		// is validated directly against Win32 owner/DACL protection and ancestor chain.
		return nil
	default:
		// Strictly Windows System32 for built-in utilities (e.g. netstat).
		dirs = append(dirs, sys32)
	}
	return dedupeWinDirs(dirs)
}

func windowsCandidateNames(name string) []string {
	lower := strings.ToLower(name)
	hasExe := strings.HasSuffix(lower, ".exe")
	switch lower {
	case "python3":
		return []string{"python3.exe", "python.exe"}
	default:
		if hasExe {
			return []string{name}
		}
		return []string{name + ".exe"}
	}
}

// verifyWindowsPathACL inspects owner SID and DACL entries of a single file or
// directory via GetNamedSecurityInfoW and validates them through validateWindowsACLPolicy.
func verifyWindowsPathACL(p string, isDir, isDriveRoot bool) error {
	ptr, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return err
	}
	var ownerSID *syscall.SID
	var dacl uintptr
	var sd uintptr
	r1, _, _ := procGetNamedSecInfoW.Call(
		uintptr(unsafe.Pointer(ptr)),
		winSEFileObject,
		winOwnerSecurityInfo|winDACLSecurityInfo,
		uintptr(unsafe.Pointer(&ownerSID)),
		0,
		uintptr(unsafe.Pointer(&dacl)),
		0,
		uintptr(unsafe.Pointer(&sd)),
	)
	if r1 != 0 {
		return fmt.Errorf("GetNamedSecurityInfoW(%q) failed: errno=%d", p, r1)
	}
	if sd != 0 {
		defer syscall.LocalFree(syscall.Handle(sd))
	}
	if ownerSID == nil {
		return fmt.Errorf("missing owner SID on %q", p)
	}
	ownerStr, sErr := ownerSID.String()
	if sErr != nil {
		return fmt.Errorf("cannot decode owner SID on %q: %w", p, sErr)
	}
	if dacl == 0 {
		// Null DACL grants Everyone full control — fail closed!
		return fmt.Errorf("null DACL rejected on %q", p)
	}
	var sizeInfo winAclSizeInfo
	okInfo, _, callErr := procGetAclInformation.Call(
		dacl,
		uintptr(unsafe.Pointer(&sizeInfo)),
		uintptr(unsafe.Sizeof(sizeInfo)),
		winAclSizeInformation,
	)
	if okInfo == 0 {
		return fmt.Errorf("GetAclInformation(%q) failed: %v", p, callErr)
	}
	effectiveMask := uint32(winFileWriteAccessMask)
	if isDir {
		if isDriveRoot {
			effectiveMask = winDriveRootWriteAccessMask
		} else {
			effectiveMask = winDirWriteAccessMask
		}
	}
	grants := make([]winACEGrant, 0, sizeInfo.AceCount)
	for i := uint32(0); i < sizeInfo.AceCount; i++ {
		var hdr *winAccessAllowedAceHeader
		okAce, _, aceErr := procGetAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&hdr)))
		if okAce == 0 || hdr == nil {
			return fmt.Errorf("GetAce(%q, %d) failed: %v", p, i, aceErr)
		}
		// Skip inherit-only ACEs on directories (apply only to future child objects, not this dir).
		if isDir && (hdr.AceFlags&winInheritOnlyAceFlag) != 0 {
			continue
		}
		switch hdr.AceType {
		case winAccessDeniedAceType, winAccessDeniedObjectAceType:
			// Explicit DENY ACEs only restrict access.
			continue
		case winAccessAllowedAceType:
			sidPtr := (*syscall.SID)(unsafe.Add(unsafe.Pointer(hdr), unsafe.Sizeof(winAccessAllowedAceHeader{})))
			sidStr, sidErr := sidPtr.String()
			if sidErr != nil {
				return fmt.Errorf("cannot decode ACE[%d] SID on %q: %w", i, p, sidErr)
			}
			grants = append(grants, winACEGrant{
				SID:      sidStr,
				Writable: (hdr.Mask & effectiveMask) != 0,
			})
		case winAccessAllowedObjectAceType, winAccessAllowedCallbackAceType, winAccessAllowedCallbackObjType:
			// Uninspectable allow ACE types fail closed rather than silently bypassing policy (S0-3).
			return fmt.Errorf("unsupported allow ACE type %d on %q", hdr.AceType, p)
		default:
			// Fail closed on unrecognized ACE types that may grant permissions.
			return fmt.Errorf("unrecognized ACE type %d on %q", hdr.AceType, p)
		}
	}
	return validateWindowsACLPolicy(p, ownerStr, grants)
}

// verifyWindowsExecutableChain verifies that resolved AND every parent directory
// up to the system drive root have no reparse points and satisfy protected ACLs (S0-3).
func verifyWindowsExecutableChain(resolved, sysDrive string) error {
	if !strings.EqualFold(filepath.VolumeName(resolved), sysDrive) {
		return fmt.Errorf("executable %q is not on system drive %s", resolved, sysDrive)
	}
	cur := filepath.Clean(resolved)
	driveRoot := strings.ToLower(sysDrive + `\`)
	reachedRoot := false
	for depth := 0; depth < 64; depth++ {
		st, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected in Windows executable chain: %q", cur)
		}
		if raw, ok := st.Sys().(*syscall.Win32FileAttributeData); ok && raw != nil {
			if raw.FileAttributes&winFileAttrReparsePoint != 0 {
				return fmt.Errorf("reparse point rejected in Windows executable chain: %q", cur)
			}
		}
		isRoot := strings.ToLower(cur) == driveRoot || filepath.Dir(cur) == cur
		if err := verifyWindowsPathACL(cur, st.IsDir(), isRoot); err != nil {
			return err
		}
		if isRoot {
			reachedRoot = true
			break
		}
		cur = filepath.Dir(cur)
	}
	if !reachedRoot {
		return fmt.Errorf("Windows executable ancestor chain exceeded 64 levels without reaching drive root: %q", resolved)
	}
	return nil
}

func resolveTrustedWindowsExecutable(p, sysDrive string, trustedRoots, forbiddenDirs []string, requireTrustedRoot bool) (string, error) {
	clean := filepath.Clean(p)
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	resolved = filepath.Clean(resolved)
	if requireTrustedRoot {
		if err := validateTrustedWindowsExePath(clean, resolved, trustedRoots, forbiddenDirs); err != nil {
			return "", err
		}
	} else {
		// Explicit SULA_BIO_PYTHON: check shape, forbidden dirs, no escape, and strict Win32 ACL chain.
		if err := validateExplicitWindowsExePath(clean, resolved, sysDrive, forbiddenDirs); err != nil {
			return "", err
		}
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 || st.Size() == 0 {
		return "", fmt.Errorf("executable %q is not a non-empty regular file", resolved)
	}
	if err := verifyWindowsExecutableChain(resolved, sysDrive); err != nil {
		return "", err
	}
	return resolved, nil
}

func lookPathOS(name string) (string, error) {
	winDir, err := windowsSystemDir()
	if err != nil {
		return "", err
	}
	sysDrive := filepath.VolumeName(winDir)
	forbid := windowsForbiddenDirs()

	// Python on Windows is ONLY permitted via explicit SULA_BIO_PYTHON verified by
	// strict path shape, non-temp/non-cwd, system drive, and full Win32 DACL/owner chain (S0-3).
	if strings.EqualFold(name, "python3") || strings.EqualFold(name, "python") {
		explicit := strings.TrimSpace(os.Getenv("SULA_BIO_PYTHON"))
		if explicit == "" {
			return "", fmt.Errorf("%s requires explicit ACL-protected SULA_BIO_PYTHON on Windows", name)
		}
		base := strings.ToLower(filepath.Base(explicit))
		if base != "python.exe" && base != "python3.exe" {
			return "", fmt.Errorf("SULA_BIO_PYTHON must point to python.exe or python3.exe")
		}
		resolved, vErr := resolveTrustedWindowsExecutable(explicit, sysDrive, nil, forbid, false)
		if vErr == nil {
			resBase := strings.ToLower(filepath.Base(resolved))
			if resBase != "python.exe" && resBase != "python3.exe" {
				return "", fmt.Errorf("resolved SULA_BIO_PYTHON %q must be python.exe or python3.exe", resolved)
			}
			return resolved, nil
		}
		return "", fmt.Errorf("SULA_BIO_PYTHON %q failed Windows ACL/trust verification: %w", explicit, vErr)
	}

	trustedDirs := trustedDirsForWindowsTool(name, winDir)
	candidates := windowsCandidateNames(name)
	for _, dir := range trustedDirs {
		for _, cand := range candidates {
			p := filepath.Join(dir, cand)
			if resolved, rErr := resolveTrustedWindowsExecutable(p, sysDrive, trustedDirs, forbid, true); rErr == nil {
				return resolved, nil
			}
		}
	}
	// Never fall back to arbitrary PATH lookup on Windows (S0-3).
	return "", fmt.Errorf("%s executable unavailable in ACL-protected Windows system directories", name)
}

func defaultSafeEnv(home string) []string {
	winDir, err := windowsSystemDir()
	if err != nil {
		winDir = `C:\Windows`
	}
	sysDrive := filepath.VolumeName(winDir)
	if sysDrive == "" {
		sysDrive = "C:"
	}
	programData := filepath.Join(sysDrive+`\`, "ProgramData")
	minPath := filepath.Join(winDir, "System32") + ";" + filepath.Join(winDir, "System32", "OpenSSH")
	env := []string{
		"LC_ALL=C", "LANG=C", "TZ=UTC", "PYTHONUTF8=1",
		"OS=Windows_NT",
		"HOME=" + home, "USERPROFILE=" + home, "XDG_CONFIG_HOME=" + home,
		"APPDATA=" + home, "LOCALAPPDATA=" + home,
		"SYSTEMROOT=" + winDir, "WINDIR=" + winDir, "SYSTEMDRIVE=" + sysDrive,
		"COMSPEC=" + filepath.Join(winDir, "System32", "cmd.exe"),
		"PATHEXT=.COM;.EXE",
		"ProgramData=" + programData, "ALLUSERSPROFILE=" + programData,
		"PATH=" + minPath,
		"TEMP=" + home, "TMP=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=NUL",
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_PAGER=cat", "GIT_NO_LAZY_FETCH=1",
		"GOTOOLCHAIN=local", "GOENV=off",
	}
	if homeVol := filepath.VolumeName(home); homeVol != "" {
		homePath := strings.TrimPrefix(home, homeVol)
		if homePath == "" {
			homePath = `\`
		}
		env = append(env, "HOMEDRIVE="+homeVol, "HOMEPATH="+homePath)
	}
	return env
}

func configureCmdProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: winCreateNewProcessGroup}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Kill()
	}
}

func emptyHome() (string, func(), error) {
	home, err := os.MkdirTemp("", "sula-exec-")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return `C:\nonexistent`, func() {}, nil
		}
		return "", nil, err
	}
	return home, func() { _ = os.RemoveAll(home) }, nil
}
