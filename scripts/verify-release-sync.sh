#!/bin/sh
set -eu

# Sula Bio end-of-release consistency gate.
# Verifies byte-for-byte and semantic parity between the public site release
# manifest (https://bio.sula.page/releases/latest.json) and the GitHub Release
# manifest before a release is considered complete.
#
# Modes:
# - Default / strict (--grace-hours 0): fails closed (exit 1) on any version,
#   tag, release_seq, channel, signer, signature, or byte-level SHA-256 drift.
# - Scheduled grace (--grace-hours N, e.g. 24): if the site still serves a
#   valid, strictly older release (site.release_seq < github.release_seq) and
#   the GitHub Release published_at timestamp is strictly within N hours of
#   now (UTC), emits a warning (including GitHub Actions ::warning::) and
#   exits 0; otherwise fails closed (exit 1).

DEFAULT_SITE_URL="https://bio.sula.page/releases/latest.json"
DEFAULT_GH_LATEST_URL="https://github.com/tynvik/sula-bio/releases/latest/download/latest.json"
DEFAULT_GH_TAG_BASE="https://github.com/tynvik/sula-bio/releases/download"
DEFAULT_GH_RELEASE_API_URL="https://api.github.com/repos/tynvik/sula-bio/releases/latest"

SITE_URL="${SULA_BIO_SITE_MANIFEST_URL:-$DEFAULT_SITE_URL}"
GITHUB_URL="${SULA_BIO_GITHUB_MANIFEST_URL:-}"
GITHUB_RELEASE_API_URL="${SULA_BIO_GITHUB_RELEASE_API_URL:-$DEFAULT_GH_RELEASE_API_URL}"
TAG="${SULA_BIO_RELEASE_TAG:-}"
EXPECT_VERSION=""
EXPECT_SEQ=""
SITE_SIG_URL=""
GITHUB_SIG_URL=""
GRACE_HOURS="0"
TIMEOUT="20"

usage() {
  cat <<'EOF'
Verify parity between the public site release manifest and GitHub Release manifest.

Usage:
  verify-release-sync.sh [--site-url URL] [--github-url URL] [--tag TAG]
                         [--expect-version VER] [--expect-seq SEQ]
                         [--site-sig-url URL] [--github-sig-url URL]
                         [--grace-hours HOURS] [--github-release-api-url URL]
                         [--timeout SECONDS]

Options:
  --site-url URL                Site manifest URL (default: https://bio.sula.page/releases/latest.json)
  --github-url URL              GitHub Release manifest URL (default: latest release, or --tag download URL)
  --tag TAG                     Expected release tag (e.g. v1.2.0); also selects tag download URL if --github-url is unset
  --expect-version VER          Expected manifest version (e.g. 1.2.0)
  --expect-seq SEQ              Expected positive integer release_seq (e.g. 13)
  --site-sig-url URL            Optional site detached SSHSIG URL to verify against manifest sig
  --github-sig-url URL          Optional GitHub detached SSHSIG URL to verify against site sig and manifest sig
  --grace-hours HOURS           Allow strictly older valid site release within HOURS of GitHub published_at (default: 0)
  --github-release-api-url URL  GitHub Releases API URL used to read published_at during grace checks
  --timeout SECONDS             Per-request HTTP timeout in seconds (default: 20)
  -h, --help                    Show this help message

Environment:
  SULA_BIO_SITE_MANIFEST_URL       Default --site-url
  SULA_BIO_GITHUB_MANIFEST_URL     Default --github-url
  SULA_BIO_GITHUB_RELEASE_API_URL  Default --github-release-api-url
  SULA_BIO_RELEASE_TAG             Default --tag
  GITHUB_TOKEN                     Optional bearer token for api.github.com requests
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
    --github-release-api-url)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --github-release-api-url requires a value" >&2; exit 2; }
      GITHUB_RELEASE_API_URL="$2"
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
    --grace-hours)
      [ "$#" -ge 2 ] || { echo "verify-release-sync: --grace-hours requires a value" >&2; exit 2; }
      GRACE_HOURS="$2"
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

exec "$PYBIN" - "$SITE_URL" "$GITHUB_URL" "$TAG" "$EXPECT_VERSION" "$EXPECT_SEQ" "$SITE_SIG_URL" "$GITHUB_SIG_URL" "$GRACE_HOURS" "$GITHUB_RELEASE_API_URL" "$TIMEOUT" <<'PY'
import datetime
import hashlib
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_BYTES = 1 << 20  # 1 MiB
VALID_CHANNELS = {"stable", "beta", "nightly"}


def fail(msg: str) -> None:
    print(f"verify-release-sync: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def is_loopback_host(host: str) -> bool:
    h = (host or "").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def validate_url(label: str, raw: str) -> None:
    u = urllib.parse.urlparse(raw)
    scheme = (u.scheme or "").lower()
    if scheme == "https" and u.hostname:
        return
    if scheme == "http" and u.hostname:
        if is_loopback_host(u.hostname):
            return
        fail(f"{label} uses insecure plaintext http:// URL (HTTPS or loopback required): {raw}")
    fail(f"{label} has invalid or unsupported URL: {raw}")


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_url("redirect target", resolved)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_bytes(label: str, url: str, timeout: float, extra_headers=None) -> bytes:
    validate_url(label, url)
    opener = urllib.request.build_opener(SafeRedirectHandler())
    headers = {"User-Agent": "sula-bio-release-sync/1"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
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
    if doc["channel"] not in VALID_CHANNELS:
        fail(f"{label} unexpected channel: {doc['channel']!r}")
    seq = doc.get("release_seq")
    if type(seq) is not int or seq <= 0:
        fail(f"{label} release_seq must be a positive integer, got {seq!r}")
    plats = doc.get("platforms")
    if not isinstance(plats, dict) or not plats:
        fail(f"{label} missing or empty platforms map")
    return doc


def parse_rfc3339_utc(label: str, raw: str) -> datetime.datetime:
    if not isinstance(raw, str) or not raw.strip():
        fail(f"{label} missing or empty timestamp")
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError as exc:
        fail(f"{label} invalid RFC 3339 timestamp {raw!r}: {exc}")
    if dt.tzinfo is None:
        fail(f"{label} timestamp missing timezone offset: {raw!r}")
    return dt.astimezone(datetime.timezone.utc)


def format_duration(seconds: float) -> str:
    total_mins = max(0, int(seconds // 60))
    hours, mins = divmod(total_mins, 60)
    return f"{hours}h {mins}m"


def check_grace_window(
    site_doc: dict,
    gh_doc: dict,
    grace_hours: float,
    api_url: str,
    timeout: float,
) -> tuple[bool, str]:
    headers = {"Accept": "application/vnd.github+json"}
    parsed = urllib.parse.urlparse(api_url)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and ((parsed.hostname or "").lower() == "api.github.com" or is_loopback_host(parsed.hostname or "")):
        headers["Authorization"] = f"Bearer {token}"

    api_raw = fetch_bytes("github release API", api_url, timeout, extra_headers=headers)
    try:
        meta = json.loads(api_raw.decode("utf-8"))
    except Exception as exc:
        fail(f"github release API returned invalid JSON: {exc}")
    if not isinstance(meta, dict):
        fail("github release API response must be a JSON object")

    api_tag = meta.get("tag_name")
    if api_tag is not None and api_tag != gh_doc["tag"]:
        fail(
            f"github release API tag_name={api_tag!r} does not match github manifest tag={gh_doc['tag']!r}"
        )

    published_raw = meta.get("published_at")
    published_at = parse_rfc3339_utc("github release published_at", published_raw)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    elapsed = (now_utc - published_at).total_seconds()
    grace_seconds = grace_hours * 3600.0

    if elapsed < -300.0:
        fail(f"github release published_at={published_raw!r} is unexpectedly in the future")
    if elapsed >= grace_seconds:
        return (
            False,
            f"grace window expired ({format_duration(elapsed)} elapsed >= {grace_hours:g}h since published_at={published_raw})",
        )

    remaining = max(0.0, grace_seconds - max(0.0, elapsed))
    return (
        True,
        f"site is on older valid release {site_doc['tag']} (release_seq={site_doc['release_seq']}) "
        f"while GitHub latest is {gh_doc['tag']} (release_seq={gh_doc['release_seq']}), "
        f"published {format_duration(max(0.0, elapsed))} ago ({published_raw}); "
        f"{format_duration(remaining)} remaining in {grace_hours:g}h deployment grace window",
    )


def main() -> None:
    (
        site_url,
        gh_url,
        expect_tag,
        expect_ver,
        expect_seq_raw,
        site_sig_url,
        gh_sig_url,
        grace_hours_raw,
        api_url,
        timeout_raw,
    ) = sys.argv[1:11]

    try:
        timeout = float(timeout_raw)
        if timeout <= 0 or timeout > 300:
            raise ValueError("out of range")
    except ValueError:
        fail(f"invalid --timeout value: {timeout_raw!r}")

    try:
        grace_hours = float(grace_hours_raw)
        if grace_hours < 0 or grace_hours > 168:
            raise ValueError("out of range")
    except ValueError:
        fail(f"invalid --grace-hours value: {grace_hours_raw!r}")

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

    # Validate each detached signature against its own manifest first (must hold even in grace mode).
    site_sig_raw = None
    gh_sig_raw = None
    if site_sig_url:
        site_sig_raw = fetch_bytes("site signature", site_sig_url, timeout)
        if site_sig_raw.decode("utf-8", errors="replace") != site_doc["sig"]:
            fail("site detached signature differs from site manifest sig")
    if gh_sig_url:
        gh_sig_raw = fetch_bytes("github signature", gh_sig_url, timeout)
        if gh_sig_raw.decode("utf-8", errors="replace") != gh_doc["sig"]:
            fail("github detached signature differs from github manifest sig")

    # Explicit expectations must always match the target GitHub release.
    gh_expect_errors = []
    if expect_tag and gh_doc["tag"] != expect_tag:
        gh_expect_errors.append(f"github expected tag {expect_tag!r}, got {gh_doc['tag']!r}")
    if expect_ver and gh_doc["version"] != expect_ver:
        gh_expect_errors.append(f"github expected version {expect_ver!r}, got {gh_doc['version']!r}")
    if expect_seq is not None and gh_doc["release_seq"] != expect_seq:
        gh_expect_errors.append(f"github expected release_seq {expect_seq}, got {gh_doc['release_seq']}")
    if gh_expect_errors:
        fail("; ".join(gh_expect_errors))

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

    if site_sig_raw is not None and gh_sig_raw is not None:
        site_sig_sha = hashlib.sha256(site_sig_raw).hexdigest()
        gh_sig_sha = hashlib.sha256(gh_sig_raw).hexdigest()
        if site_sig_sha != gh_sig_sha:
            mismatches.append(f"sig sha256: site={site_sig_sha} != github={gh_sig_sha}")

    if not mismatches:
        print(
            f"verify-release-sync: OK version={site_doc['version']} tag={site_doc['tag']} "
            f"release_seq={site_doc['release_seq']} channel={site_doc['channel']} sha256={site_sha}"
        )
        return

    # Grace mode applies ONLY when site is on a valid strictly older release of the same channel & signer.
    if (
        grace_hours > 0
        and site_doc["release_seq"] < gh_doc["release_seq"]
        and site_doc["channel"] == gh_doc["channel"]
        and site_doc["signer"] == gh_doc["signer"]
    ):
        in_grace, detail = check_grace_window(site_doc, gh_doc, grace_hours, api_url, timeout)
        if in_grace:
            print(f"::warning title=Release Sync Grace Window::{detail}")
            print(f"verify-release-sync: WARN (grace): {detail}")
            return
        mismatches.append(detail)

    fail("; ".join(mismatches))


if __name__ == "__main__":
    main()
PY
