#!/bin/sh
set -eu

# Sula Bio Standard 1.0 universal installer (SPEC-1.0 §9.5).
# Verifies sula-bio/release@1 manifest via OpenSSH `ssh-keygen -Y verify`
# against the pinned official release root SSH Ed25519 public key before
# downloading, SHA-256 checking, and atomically installing `sula-bio`.

DEFAULT_MANIFEST_URL="https://bio.sula.page/releases/latest.json"
DEFAULT_ROOT_PUBKEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIKRTNZcso0vaUDi2pbycxXhSyMg+J4elcSdjGj/cf/w release-root@sula-bio.org"
SSHSIG_NAMESPACE="sula-bio-release@1"
SSHSIG_PRINCIPAL="release-root@sula-bio.org"

MANIFEST_URL="${SULA_BIO_MANIFEST_URL:-}"
BASE_URL="${SULA_BIO_BASE_URL:-}"
BINDIR="${BINDIR:-$HOME/.local/bin}"
PUBKEY="${SULA_BIO_RELEASE_PUBKEY:-$DEFAULT_ROOT_PUBKEY}"
INSECURE_SKIP_SIG=0
RUN_SETUP=0

usage() {
  cat <<'EOF'
Install Sula Bio (sula-bio) with mandatory SSHSIG manifest and SHA-256 verification.

Usage:
  install.sh [--bindir DIR] [--manifest-url URL] [--base-url URL]
             [--pubkey KEY] [--setup] [--insecure-skip-signature]

Options:
  --bindir DIR               Target installation directory (default: $HOME/.local/bin)
  --manifest-url URL         Explicit sula-bio/release@1 manifest URL
  --base-url URL             Release base URL (fetches <base-url>/latest.json)
  --pubkey KEY               Override trusted OpenSSH Ed25519 release public key
  --setup                    Run `sula-bio setup` after installation
  --insecure-skip-signature  Bypass SSHSIG verification (unsafe; emits stderr warning)
  -h, --help                 Show this help message

Environment:
  SULA_BIO_MANIFEST_URL      Default manifest URL (default: https://bio.sula.page/releases/latest.json)
  SULA_BIO_BASE_URL          Alternative release base URL
  SULA_BIO_RELEASE_PUBKEY    Override pinned release root public key
  BINDIR                     Target binary directory (default: $HOME/.local/bin)
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --setup)
      RUN_SETUP=1
      shift
      ;;
    --bindir)
      [ "$#" -ge 2 ] || { echo "sula-bio install: --bindir requires a directory" >&2; exit 2; }
      BINDIR="$2"
      shift 2
      ;;
    --manifest-url)
      [ "$#" -ge 2 ] || { echo "sula-bio install: --manifest-url requires a URL" >&2; exit 2; }
      MANIFEST_URL="$2"
      shift 2
      ;;
    --base-url)
      [ "$#" -ge 2 ] || { echo "sula-bio install: --base-url requires a URL" >&2; exit 2; }
      BASE_URL="$2"
      shift 2
      ;;
    --pubkey)
      [ "$#" -ge 2 ] || { echo "sula-bio install: --pubkey requires a key" >&2; exit 2; }
      PUBKEY="$2"
      shift 2
      ;;
    --insecure-skip-signature)
      INSECURE_SKIP_SIG=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "sula-bio install: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$MANIFEST_URL" ]; then
  if [ -n "$BASE_URL" ]; then
    BASE_URL="${BASE_URL%/}"
    case "$BASE_URL" in
      *.json) MANIFEST_URL="$BASE_URL" ;;
      *)      MANIFEST_URL="${BASE_URL}/latest.json" ;;
    esac
  else
    MANIFEST_URL="$DEFAULT_MANIFEST_URL"
  fi
fi

validate_url() {
  u="$1"
  case "$u" in
    https://*)
      return 0
      ;;
    http://127.0.0.1/*|http://127.0.0.1:*|http://localhost/*|http://localhost:*|"http://[::1]/"*|"http://[::1]:"*)
      return 0
      ;;
    http://*)
      if [ "$INSECURE_SKIP_SIG" -eq 1 ]; then
        return 0
      fi
      echo "sula-bio install: plaintext http:// URL rejected (HTTPS or loopback required): $u" >&2
      exit 1
      ;;
    *)
      echo "sula-bio install: unsupported URL scheme: $u" >&2
      exit 1
      ;;
  esac
}

validate_url "$MANIFEST_URL"

RAW_OS=$(uname -s)
case "$RAW_OS" in
  Darwin)  OS="darwin" ;;
  Linux)   OS="linux" ;;
  FreeBSD) OS="freebsd" ;;
  OpenBSD) OS="openbsd" ;;
  NetBSD)  OS="netbsd" ;;
  *)
    echo "sula-bio install: unsupported OS: $RAW_OS" >&2
    exit 1
    ;;
esac

RAW_ARCH=$(uname -m)
case "$RAW_ARCH" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  riscv64)       ARCH="riscv64" ;;
  *)
    echo "sula-bio install: unsupported architecture: $RAW_ARCH" >&2
    exit 1
    ;;
esac

PLATFORM="${OS}/${ARCH}"

download() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    case "$url" in
      https://*)
        curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 -fsSL "$url" -o "$out"
        ;;
      *)
        curl --proto '=http,https' --connect-timeout 15 --max-time 180 -fsSL "$url" -o "$out"
        ;;
    esac
  elif command -v wget >/dev/null 2>&1; then
    case "$url" in
      https://*)
        if wget --help 2>&1 | grep -q -- '--https-only'; then
          wget --https-only --secure-protocol=TLSv1_2 --timeout=20 --tries=1 -qO "$out" "$url"
        else
          wget -T 20 -qO "$out" "$url"
        fi
        ;;
      *)
        if wget --help 2>&1 | grep -q -- '--timeout'; then
          wget --timeout=20 --tries=1 -qO "$out" "$url"
        else
          wget -T 20 -qO "$out" "$url"
        fi
        ;;
    esac
  else
    echo "sula-bio install: curl or wget is required" >&2
    exit 1
  fi
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v sha256 >/dev/null 2>&1; then
    sha256 -q "$1"
  else
    echo "sula-bio install: shasum, sha256sum, or sha256 is required" >&2
    exit 1
  fi
}

if ! command -v python3 >/dev/null 2>&1; then
  echo "sula-bio install: python3 is required to parse and verify sula-bio/release@1 manifests" >&2
  exit 1
fi

if [ "$INSECURE_SKIP_SIG" -eq 0 ]; then
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "sula-bio install: ssh-keygen is required for mandatory SSHSIG verification (or pass --insecure-skip-signature)" >&2
    exit 1
  fi
else
  echo "WARNING: --insecure-skip-signature enabled; skipping cryptographic SSHSIG verification of release manifest!" >&2
fi

WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/sula-bio-install.XXXXXX")
STAGED=""
cleanup() {
  rm -rf "$WORKDIR"
  if [ -n "$STAGED" ] && [ -e "$STAGED" ]; then
    rm -f "$STAGED"
  fi
}
trap cleanup EXIT INT TERM

MANIFEST_FILE="${WORKDIR}/latest.json"
DIGEST_FILE="${WORKDIR}/manifest.digest"
SIG_FILE="${WORKDIR}/manifest.sig"
META_FILE="${WORKDIR}/manifest.meta"

echo "Fetching sula-bio/release@1 manifest from ${MANIFEST_URL}..."
download "$MANIFEST_URL" "$MANIFEST_FILE"

python3 - "$MANIFEST_FILE" "$PLATFORM" "$PUBKEY" "$INSECURE_SKIP_SIG" "$DIGEST_FILE" "$SIG_FILE" "$META_FILE" "$MANIFEST_URL" <<'PYEOF'
import base64
import datetime
import hashlib
import json
import re
import struct
import sys
import urllib.parse

manifest_path, platform, pubkey_line, insecure_flag, digest_path, sig_path, meta_path, manifest_url = sys.argv[1:9]
insecure = insecure_flag == "1"

def fail(msg):
    sys.stderr.write(f"sula-bio install: {msg}\n")
    sys.exit(1)

def reject_dups(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            fail(f"duplicate JSON key in manifest: {k}")
        out[k] = v
    return out

def reject_float(s):
    fail(f"float forbidden in Restricted JCS manifest: {s}")

try:
    with open(manifest_path, "rb") as f:
        raw = f.read()
    m = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_dups, parse_float=reject_float)
except Exception as e:
    fail(f"invalid release manifest JSON: {e}")

if not isinstance(m, dict):
    fail("release manifest must be a JSON object")
if "crit" in m:
    crit = m["crit"]
    if not isinstance(crit, list) or len(crit) > 0:
        fail(f"E_UNSUPPORTED_CRIT: unsupported critical extension in release manifest: {crit!r}")
if m.get("format") != "sula-bio/release@1":
    fail(f"unexpected manifest format: {m.get('format')!r}")

seq = m.get("release_seq")
if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
    fail(f"invalid release_seq: {seq!r}")

expires_str = m.get("expires", "")
if not isinstance(expires_str, str) or not expires_str.endswith("Z"):
    fail("manifest expires must be an RFC 3339 UTC timestamp ending in Z")
try:
    exp_dt = datetime.datetime.fromisoformat(expires_str.replace("Z", "+00:00"))
except Exception as e:
    fail(f"invalid manifest expires timestamp: {e}")
now_dt = datetime.datetime.now(datetime.timezone.utc)
if now_dt >= exp_dt:
    fail(f"manifest expired at {expires_str} (freeze protection)")

next_digest = m.get("next_digest", "")
if not isinstance(next_digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", next_digest):
    fail("manifest missing valid sha256:<64hex> next_digest")

version = m.get("version", "")
tag = m.get("tag", "")
channel = m.get("channel", "")
if not isinstance(version, str) or not version.strip():
    fail("manifest version is empty")

platforms = m.get("platforms")
if not isinstance(platforms, dict) or not platforms:
    fail("manifest contains no platforms")
art = platforms.get(platform)
if not isinstance(art, dict):
    fail(f"platform {platform} not found in release manifest")

art_filename = art.get("filename", "")
art_url = art.get("url", "")
art_size = art.get("size", 0)
art_sha256 = art.get("sha256", "")
if not isinstance(art_filename, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", art_filename) or ".." in art_filename:
    fail(f"invalid artifact filename: {art_filename!r}")
if not isinstance(art_url, str) or not art_url:
    fail("artifact url is empty")
if isinstance(art_size, bool) or not isinstance(art_size, int) or art_size <= 0 or art_size > (64 << 20):
    fail(f"invalid artifact size: {art_size!r}")
if not isinstance(art_sha256, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", art_sha256):
    fail(f"invalid artifact sha256: {art_sha256!r}")

# Verify signer fingerprint matches pinned root public key if present.
pk_parts = pubkey_line.strip().split()
if len(pk_parts) < 2 or pk_parts[0] not in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
    fail("invalid release root SSH public key")
try:
    pk_blob = base64.b64decode(pk_parts[1], validate=True)
except Exception as e:
    fail(f"invalid base64 in release root SSH public key: {e}")
expected_fp = "SHA256:" + base64.b64encode(hashlib.sha256(pk_blob).digest()).decode("ascii").rstrip("=")
signer = m.get("signer", "")
if not insecure and signer and signer != expected_fp:
    fail(f"manifest signer {signer} does not match pinned root key {expected_fp}")

# Compute normative ManifestDigest:
# "sha256:" || hex(SHA-256(FrameTuple("sula-bio/release@1", JCS(env))))
# Excludes "sig" and "signer" while preserving all unknown non-critical fields.
def validate_jcs_ints(v):
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        if v < -9007199254740991 or v > 9007199254740991:
            fail(f"integer outside Restricted JCS safe range: {v}")
        return
    if isinstance(v, list):
        for item in v:
            validate_jcs_ints(item)
        return
    if isinstance(v, dict):
        for val in v.values():
            validate_jcs_ints(val)
        return
    fail(f"unsupported JCS value type: {type(v).__name__}")

env = {k: v for k, v in m.items() if k not in ("sig", "signer")}
validate_jcs_ints(env)

jcs_bytes = json.dumps(env, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
domain = b"sula-bio/release@1"
framed = struct.pack(">Q", len(domain)) + domain + struct.pack(">Q", len(jcs_bytes)) + jcs_bytes
digest = "sha256:" + hashlib.sha256(framed).hexdigest()

with open(digest_path, "wb") as f:
    f.write(digest.encode("ascii"))

sig = m.get("sig", "")
if isinstance(sig, str) and sig.strip():
    with open(sig_path, "wb") as f:
        f.write(sig.encode("utf-8"))

def is_safe_segment(s):
    return isinstance(s, str) and bool(s) and s != "." and ".." not in s and bool(re.fullmatch(r"[A-Za-z0-9._-]+", s))

def derive_official_fallback(primary_url, man_url, tag_val, filename_val):
    raw = (primary_url or "").strip()
    if not raw or ".." in raw or "%" in raw or "\\" in raw:
        return ""
    m_raw = (man_url or "").strip()
    if m_raw:
        if ".." in m_raw or "%" in m_raw or "\\" in m_raw:
            return ""
        try:
            mu = urllib.parse.urlsplit(m_raw)
            m_port = mu.port
        except ValueError:
            return ""
        if mu.scheme.lower() != "https" or mu.username is not None or mu.password is not None or m_port is not None:
            return ""
        m_host = (mu.hostname or "").lower()
        if m_host != "bio.sula.page" and not (m_host == "github.com" and mu.path.startswith("/tynvik/sula-bio/")):
            return ""
    try:
        u = urllib.parse.urlsplit(raw)
        u_port = u.port
    except ValueError:
        return ""
    if u.scheme.lower() != "https" or u.username is not None or u.password is not None or u_port is not None or u.query or u.fragment:
        return ""
    t = tag_val.strip() if isinstance(tag_val, str) else ""
    fn = filename_val.strip() if isinstance(filename_val, str) else ""
    if t and not is_safe_segment(t):
        return ""
    if fn and not is_safe_segment(fn):
        return ""
    host = (u.hostname or "").lower()
    if host == "github.com":
        prefix = "/tynvik/sula-bio/releases/download/"
        if not u.path.startswith(prefix):
            return ""
        parts = u.path[len(prefix):].split("/")
        if len(parts) != 2:
            return ""
        url_tag, url_file = parts
        if not is_safe_segment(url_tag) or not is_safe_segment(url_file):
            return ""
        if t and t != url_tag:
            return ""
        if fn and fn != url_file:
            return ""
        fb = f"https://bio.sula.page/releases/{url_tag}/{url_file}"
        return fb if fb != raw else ""
    if host == "bio.sula.page":
        prefix = "/releases/"
        if not u.path.startswith(prefix):
            return ""
        parts = u.path[len(prefix):].split("/")
        if not parts or not all(is_safe_segment(p) for p in parts):
            return ""
        url_file = parts[-1]
        if fn and fn != url_file:
            return ""
        eff_tag = ""
        if len(parts) == 2 and parts[0] != "latest":
            if t and t != parts[0]:
                return ""
            eff_tag = parts[0]
        elif t:
            eff_tag = t
        else:
            return ""
        fb = f"https://github.com/tynvik/sula-bio/releases/download/{eff_tag}/{url_file}"
        return fb if fb != raw else ""
    return ""

fallback_url = derive_official_fallback(art_url, manifest_url, tag, art_filename)

with open(meta_path, "w", encoding="utf-8") as f:
    f.write(f"{art_filename}\n{art_url}\n{art_sha256.split(':', 1)[1]}\n{art_size}\n{version}\n{fallback_url}\n")
PYEOF

if [ "$INSECURE_SKIP_SIG" -eq 0 ]; then
  if [ ! -s "$SIG_FILE" ]; then
    # Fallback to detached .sig if not embedded in JSON.
    if ! download "${MANIFEST_URL}.sig" "$SIG_FILE" 2>/dev/null || [ ! -s "$SIG_FILE" ]; then
      echo "sula-bio install: release manifest is unsigned (missing SSHSIG sig)" >&2
      exit 1
    fi
  fi

  KEY_TYPE=$(printf '%s\n' "$PUBKEY" | awk '{print $1}')
  KEY_DATA=$(printf '%s\n' "$PUBKEY" | awk '{print $2}')
  ALLOWED_SIGNERS="${WORKDIR}/allowed_signers"
  printf '%s %s %s\n' "$SSHSIG_PRINCIPAL" "$KEY_TYPE" "$KEY_DATA" > "$ALLOWED_SIGNERS"

  if ! ssh-keygen -Y verify \
    -f "$ALLOWED_SIGNERS" \
    -I "$SSHSIG_PRINCIPAL" \
    -n "$SSHSIG_NAMESPACE" \
    -s "$SIG_FILE" < "$DIGEST_FILE" >/dev/null 2>&1; then
    echo "sula-bio install: SSHSIG signature verification failed for ${MANIFEST_URL}" >&2
    exit 1
  fi
fi

ART_FILENAME=$(sed -n '1p' "$META_FILE")
ART_URL=$(sed -n '2p' "$META_FILE")
EXPECTED_SHA256=$(sed -n '3p' "$META_FILE")
EXPECTED_SIZE=$(sed -n '4p' "$META_FILE")
RELEASE_VERSION=$(sed -n '5p' "$META_FILE")
FALLBACK_URL=$(sed -n '6p' "$META_FILE")

validate_url "$ART_URL"

echo "Downloading ${ART_FILENAME} (v${RELEASE_VERSION}, ${PLATFORM})..."
DOWNLOAD_PATH="${WORKDIR}/${ART_FILENAME}"
if ! download "$ART_URL" "$DOWNLOAD_PATH"; then
  rm -f "$DOWNLOAD_PATH"
  if [ -n "$FALLBACK_URL" ]; then
    validate_url "$FALLBACK_URL"
    echo "sula-bio install: primary download failed; falling back to official mirror ${FALLBACK_URL}..." >&2
    download "$FALLBACK_URL" "$DOWNLOAD_PATH"
  else
    echo "sula-bio install: download failed for ${ART_URL}" >&2
    exit 1
  fi
fi

ACTUAL_SHA256=$(sha256_file "$DOWNLOAD_PATH")
if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
  echo "sula-bio install: SHA-256 mismatch for ${ART_FILENAME}" >&2
  echo "  expected: ${EXPECTED_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi

ACTUAL_SIZE=$(wc -c < "$DOWNLOAD_PATH" | tr -d '[:space:]')
if [ "$ACTUAL_SIZE" != "$EXPECTED_SIZE" ]; then
  echo "sula-bio install: size mismatch for ${ART_FILENAME} (expected ${EXPECTED_SIZE}, actual ${ACTUAL_SIZE})" >&2
  exit 1
fi

BIN_SOURCE="$DOWNLOAD_PATH"
case "$ART_FILENAME" in
  *.tar.gz|*.tgz)
    EXTRACT_DIR="${WORKDIR}/extract"
    mkdir -p "$EXTRACT_DIR"
    if tar --no-same-owner --version >/dev/null 2>&1 || tar --help 2>&1 | grep -q -- '--no-same-owner'; then
      tar --no-same-owner -xzf "$DOWNLOAD_PATH" -C "$EXTRACT_DIR"
    else
      tar -xzf "$DOWNLOAD_PATH" -C "$EXTRACT_DIR"
    fi
    if [ -f "${EXTRACT_DIR}/sula-bio" ] && [ ! -L "${EXTRACT_DIR}/sula-bio" ]; then
      BIN_SOURCE="${EXTRACT_DIR}/sula-bio"
    else
      echo "sula-bio install: archive ${ART_FILENAME} does not contain regular sula-bio binary" >&2
      exit 1
    fi
    ;;
esac

mkdir -p "$BINDIR"
STAGED="${BINDIR}/.sula-bio.install.$$"
cp "$BIN_SOURCE" "$STAGED"
chmod 0755 "$STAGED"
mv -f "$STAGED" "${BINDIR}/sula-bio"
STAGED=""

echo "Installed sula-bio ${RELEASE_VERSION} (${PLATFORM}) -> ${BINDIR}/sula-bio (sha256=${ACTUAL_SHA256})"

case ":${PATH:-}:" in
  *":${BINDIR}:"*) ;;
  *)
    echo "Note: add ${BINDIR} to your PATH to invoke sula-bio directly."
    ;;
esac

if [ "$RUN_SETUP" -eq 1 ]; then
  "${BINDIR}/sula-bio" setup
fi
