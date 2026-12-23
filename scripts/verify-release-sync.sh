#!/bin/sh
set -eu

# Sula Bio end-of-release consistency gate.
# Verifies byte-for-byte and semantic parity between the public site release
# manifest (https://bio.sula.page/releases/latest.json) and the GitHub Release
# manifest before a release is considered complete. Fails closed (exit 1) on
# any version, tag, release_seq, channel, signer, signature, or SHA-256 drift.

DEFAULT_SITE_URL="https://bio.sula.page/releases/latest.json"
DEFAULT_GH_LATEST_URL="https://github.com/tynvik/sula-bio/releases/latest/download/latest.json"
DEFAULT_GH_TAG_BASE="https://github.com/tynvik/sula-bio/releases/download"

SITE_URL="${SULA_BIO_SITE_MANIFEST_URL:-$DEFAULT_SITE_URL}"
GITHUB_URL="${SULA_BIO_GITHUB_MANIFEST_URL:-}"
TAG="${SULA_BIO_RELEASE_TAG:-}"
EXPECT_VERSION=""
EXPECT_SEQ=""
SITE_SIG_URL=""
GITHUB_SIG_URL=""
TIMEOUT="20"

usage() {
  cat <<'EOF'
Verify parity between the public site release manifest and GitHub Release manifest.

Usage:
  verify-release-sync.sh [--site-url URL] [--github-url URL] [--tag TAG]
                         [--expect-version VER] [--expect-seq SEQ]
                         [--site-sig-url URL] [--github-sig-url URL]
                         [--timeout SECONDS]

Options:
  --site-url URL        Site manifest URL (default: https://bio.sula.page/releases/latest.json)
  --github-url URL      GitHub Release manifest URL (default: latest release, or --tag download URL)
  --tag TAG             Expected release tag (e.g. v1.2.0); also selects tag download URL if --github-url is unset
  --expect-version VER  Expected manifest version (e.g. 1.2.0)
  --expect-seq SEQ      Expected positive integer release_seq (e.g. 13)
  --site-sig-url URL    Optional site detached SSHSIG URL to verify against manifest sig
  --github-sig-url URL  Optional GitHub detached SSHSIG URL to verify against site sig and manifest sig
  --timeout SECONDS     Per-request HTTP timeout in seconds (default: 20)
  -h, --help            Show this help message

Environment:
  SULA_BIO_SITE_MANIFEST_URL    Default --site-url
  SULA_BIO_GITHUB_MANIFEST_URL  Default --github-url
  SULA_BIO_RELEASE_TAG          Default --tag
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --site-url)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --site-url requires a value" >&2; exit 2; }
      SITE_URL="$2"
      shift 2
      ;;
    --github-url)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --github-url requires a value" >&2; exit 2; }
      GITHUB_URL="$2"
      shift 2
      ;;
    --tag)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --tag requires a value" >&2; exit 2; }
      TAG="$2"
      shift 2
      ;;
    --expect-version)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --expect-version requires a value" >&2; exit 2; }
      EXPECT_VERSION="$2"
      shift 2
      ;;
    --expect-seq)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --expect-seq requires a value" >&2; exit 2; }
      EXPECT_SEQ="$2"
      shift 2
      ;;
    --site-sig-url)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --site-sig-url requires a value" >&2; exit 2; }
      SITE_SIG_URL="$2"
      shift 2
      ;;
    --github-sig-url)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --github-sig-url requires a value" >&2; exit 2; }
      GITHUB_SIG_URL="$2"
      shift 2
      ;;
    --timeout)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --timeout requires a value" >&2; exit 2; }
      TIMEOUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "verify-release-sync: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$GITHUB_URL" ]; then
  if [ -n "$TAG" ]; then
    GITHUB_URL="${DEFAULT_GH_TAG_BASE}/${TAG}/latest.json"
  else
    GITHUB_URL="$DEFAULT_GH_LATEST_URL"
  fi
fi

if command -v python3 >/dev/null 2>&1; then
  PYBIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYBIN="python"
else
  echo "verify-release-sync: python3 is required" >&2
  exit 1
fi

exec "$PYBIN" - "$SITE_URL" "$GITHUB_URL" "$TAG" "$EXPECT_VERSION" "$EXPECT_SEQ" "$SITE_SIG_URL" "$GITHUB_SIG_URL" "$TIMEOUT" <<'PY'
import hashlib
import ipaddress
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_BYTES = 1 << 20  # 1 MiB


def fail(msg: str) -> None:
    print(f"verify-release-sync: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def validate_url(label: str, raw: str) -> None:
    u = urllib.parse.urlparse(raw)
    scheme = (u.scheme or "").lower()
    if scheme == "https" and u.hostname:
        return
    if scheme == "http" and u.hostname:
        host = u.hostname.lower()
        if host == "localhost":
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        fail(f"{label} uses insecure plaintext http:// URL (HTTPS or loopback required): {raw}")
    fail(f"{label} has invalid or unsupported URL: {raw}")


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_url("redirect target", resolved)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_bytes(label: str, url: str, timeout: float) -> bytes:
    validate_url(label, url)
    opener = urllib.request.build_opener(SafeRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": "sula-bio-release-sync/1"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                fail(f"{label} returned HTTP {status}: {url}")
            data = resp.read(MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        fail(f"{label} returned HTTP {exc.code}: {url}")
    except urllib.error.URLError as exc:
        fail(f"{label} fetch failed ({url}): {exc.reason}")
    except Exception as exc:
        fail(f"{label} fetch failed ({url}): {exc}")
    if len(data) > MAX_BYTES:
        fail(f"{label} exceeds {MAX_BYTES} byte limit: {url}")
    if not data:
        fail(f"{label} returned empty body: {url}")
    return data


def parse_manifest(label: str, raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        fail(f"{label} is not valid UTF-8 JSON: {exc}")
    if not isinstance(doc, dict):
        fail(f"{label} must be a JSON object")
    if doc.get("format") != "sula-bio/release@1":
        fail(f"{label} unexpected format: {doc.get('format')!r}")
    for key in ("version", "tag", "channel", "signer", "sig"):
        val = doc.get(key)
        if not isinstance(val, str) or not val.strip():
            fail(f"{label} missing or empty string field {key!r}")
    seq = doc.get("release_seq")
    if type(seq) is not int or seq <= 0:
        fail(f"{label} release_seq must be a positive integer, got {seq!r}")
    plats = doc.get("platforms")
    if not isinstance(plats, dict) or not plats:
        fail(f"{label} missing or empty platforms map")
    return doc


def main() -> None:
    site_url, gh_url, expect_tag, expect_ver, expect_seq_raw, site_sig_url, gh_sig_url, timeout_raw = sys.argv[1:9]
    try:
        timeout = float(timeout_raw)
        if timeout <= 0 or timeout > 300:
            raise ValueError("out of range")
    except ValueError:
        fail(f"invalid --timeout value: {timeout_raw!r}")

    expect_seq = None
    if expect_seq_raw:
        if not expect_seq_raw.isdigit() or int(expect_seq_raw) <= 0:
            fail(f"invalid --expect-seq value: {expect_seq_raw!r}")
        expect_seq = int(expect_seq_raw)

    site_raw = fetch_bytes("site manifest", site_url, timeout)
    gh_raw = fetch_bytes("github manifest", gh_url, timeout)

    site_sha = hashlib.sha256(site_raw).hexdigest()
    gh_sha = hashlib.sha256(gh_raw).hexdigest()

    site_doc = parse_manifest("site manifest", site_raw)
    gh_doc = parse_manifest("github manifest", gh_raw)

    mismatches = []
    for field in ("version", "tag", "release_seq", "channel", "signer", "sig"):
        if site_doc[field] != gh_doc[field]:
            mismatches.append(f"{field}: site={site_doc[field]!r} != github={gh_doc[field]!r}")
    if site_sha != gh_sha:
        mismatches.append(f"sha256: site={site_sha} != github={gh_sha}")

    if expect_tag and site_doc["tag"] != expect_tag:
        mismatches.append(f"expected tag {expect_tag!r}, got {site_doc['tag']!r}")
    if expect_ver and site_doc["version"] != expect_ver:
        mismatches.append(f"expected version {expect_ver!r}, got {site_doc['version']!r}")
    if expect_seq is not None and site_doc["release_seq"] != expect_seq:
        mismatches.append(f"expected release_seq {expect_seq}, got {site_doc['release_seq']}")

    if site_sig_url:
        site_sig_raw = fetch_bytes("site signature", site_sig_url, timeout)
        if site_sig_raw.decode("utf-8", errors="replace") != site_doc["sig"]:
            mismatches.append("site detached signature differs from manifest sig")
        if gh_sig_url:
            gh_sig_raw = fetch_bytes("github signature", gh_sig_url, timeout)
            if hashlib.sha256(site_sig_raw).hexdigest() != hashlib.sha256(gh_sig_raw).hexdigest():
                mismatches.append(
                    f"sig sha256: site={hashlib.sha256(site_sig_raw).hexdigest()} != github={hashlib.sha256(gh_sig_raw).hexdigest()}"
                )
    elif gh_sig_url:
        gh_sig_raw = fetch_bytes("github signature", gh_sig_url, timeout)
        if gh_sig_raw.decode("utf-8", errors="replace") != gh_doc["sig"]:
            mismatches.append("github detached signature differs from manifest sig")

    if mismatches:
        fail("; ".join(mismatches))

    print(
        f"verify-release-sync: OK version={site_doc['version']} tag={site_doc['tag']} "
        f"release_seq={site_doc['release_seq']} channel={site_doc['channel']} sha256={site_sha}"
    )


if __name__ == "__main__":
    main()
PY
