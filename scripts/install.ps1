#Requires -Version 5.1
<#
.SYNOPSIS
  Sula Bio Standard 1.0 Windows installer (SPEC-1.0 §9.5).
  Verifies sula-bio/release@1 manifest via OpenSSH `ssh-keygen -Y verify`
  against the pinned official release root SSH Ed25519 public key before
  downloading, verifying SHA-256, and atomically installing `sula-bio.exe`.
#>
[CmdletBinding()]
param(
  [string]$ManifestUrl = $env:SULA_BIO_MANIFEST_URL,
  [string]$BaseUrl = $env:SULA_BIO_BASE_URL,
  [string]$InstallDir = $(if ($env:SULA_BIO_BINDIR) { $env:SULA_BIO_BINDIR } else { Join-Path $env:LOCALAPPDATA "sula-bio\bin" }),
  [string]$PubKey = $(if ($env:SULA_BIO_RELEASE_PUBKEY) { $env:SULA_BIO_RELEASE_PUBKEY } else { "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIKRTNZcso0vaUDi2pbycxXhSyMg+J4elcSdjGj/cf/w release-root@sula-bio.org" }),
  [switch]$InsecureSkipSignature,
  [switch]$Setup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
  [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
} catch {}

$DefaultManifestUrl = "https://bio.sula.page/releases/latest.json"
$SshSigNamespace = "sula-bio-release@1"
$SshSigPrincipal = "release-root@sula-bio.org"

if ([string]::IsNullOrWhiteSpace($ManifestUrl)) {
  if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
    $trimmed = $BaseUrl.TrimEnd("/")
    if ($trimmed.EndsWith(".json")) {
      $ManifestUrl = $trimmed
    } else {
      $ManifestUrl = "$trimmed/latest.json"
    }
  } else {
    $ManifestUrl = $DefaultManifestUrl
  }
}

function Assert-SafeUrl {
  param([string]$Url)
  $uri = $null
  if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$uri)) {
    throw "sula-bio install: invalid URL: $Url"
  }
  if ($uri.Scheme -eq "https") {
    return
  }
  if ($uri.Scheme -eq "http") {
    $h = $uri.Host.ToLowerInvariant()
    if ($h -eq "127.0.0.1" -or $h -eq "localhost" -or $h -eq "::1" -or $h -eq "[::1]" -or $InsecureSkipSignature) {
      return
    }
    throw "sula-bio install: plaintext http:// URL rejected (HTTPS or loopback required): $Url"
  }
  throw "sula-bio install: unsupported URL scheme '$($uri.Scheme)': $Url"
}

function Test-SafeReleaseSegment {
  param([string]$Segment)
  if ([string]::IsNullOrEmpty($Segment) -or $Segment -eq "." -or $Segment.Contains("..")) {
    return $false
  }
  return ($Segment -match '^[A-Za-z0-9._-]+$')
}

function Get-OfficialMirrorFallbackUrl {
  param(
    [string]$PrimaryUrl,
    [string]$ManifestUrl,
    [string]$Tag,
    [string]$Filename
  )
  if ([string]::IsNullOrWhiteSpace($PrimaryUrl)) { return $null }
  $raw = $PrimaryUrl.Trim()
  if ($raw.Contains("..") -or $raw.Contains("%") -or $raw.Contains("\")) { return $null }

  if (-not [string]::IsNullOrWhiteSpace($ManifestUrl)) {
    $mRaw = $ManifestUrl.Trim()
    if ($mRaw.Contains("..") -or $mRaw.Contains("%") -or $mRaw.Contains("\")) { return $null }
    $mUri = $null
    if (-not [System.Uri]::TryCreate($mRaw, [System.UriKind]::Absolute, [ref]$mUri)) { return $null }
    if ($mUri.Scheme -ne "https" -or -not $mUri.IsDefaultPort -or -not [string]::IsNullOrEmpty($mUri.UserInfo)) { return $null }
    $mHost = $mUri.Host.ToLowerInvariant()
    $isOfficialManifest = ($mHost -eq "bio.sula.page") -or ($mHost -eq "github.com" -and $mUri.AbsolutePath.StartsWith("/tynvik/sula-bio/"))
    if (-not $isOfficialManifest) { return $null }
  }

  $uri = $null
  if (-not [System.Uri]::TryCreate($raw, [System.UriKind]::Absolute, [ref]$uri)) { return $null }
  if ($uri.Scheme -ne "https" -or -not $uri.IsDefaultPort -or -not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or -not [string]::IsNullOrEmpty($uri.Fragment)) {
    return $null
  }

  $t = if ($null -ne $Tag) { $Tag.Trim() } else { "" }
  $fn = if ($null -ne $Filename) { $Filename.Trim() } else { "" }
  if (-not [string]::IsNullOrEmpty($t) -and -not (Test-SafeReleaseSegment $t)) { return $null }
  if (-not [string]::IsNullOrEmpty($fn) -and -not (Test-SafeReleaseSegment $fn)) { return $null }

  $hostLower = $uri.Host.ToLowerInvariant()
  $path = $uri.AbsolutePath
  $fallback = $null

  if ($hostLower -eq "github.com") {
    $prefix = "/tynvik/sula-bio/releases/download/"
    if (-not $path.StartsWith($prefix)) { return $null }
    $rest = $path.Substring($prefix.Length)
    $parts = $rest.Split("/")
    if ($parts.Length -ne 2) { return $null }
    $urlTag = $parts[0]
    $urlFile = $parts[1]
    if (-not (Test-SafeReleaseSegment $urlTag) -or -not (Test-SafeReleaseSegment $urlFile)) { return $null }
    if (-not [string]::IsNullOrEmpty($t) -and $t -cne $urlTag) { return $null }
    if (-not [string]::IsNullOrEmpty($fn) -and $fn -cne $urlFile) { return $null }
    $fallback = "https://bio.sula.page/releases/$urlTag/$urlFile"
  } elseif ($hostLower -eq "bio.sula.page") {
    $prefix = "/releases/"
    if (-not $path.StartsWith($prefix)) { return $null }
    $rest = $path.Substring($prefix.Length)
    $parts = $rest.Split("/")
    if ($parts.Length -lt 1) { return $null }
    foreach ($seg in $parts) {
      if (-not (Test-SafeReleaseSegment $seg)) { return $null }
    }
    $urlFile = $parts[$parts.Length - 1]
    if (-not [string]::IsNullOrEmpty($fn) -and $fn -cne $urlFile) { return $null }
    $effTag = $null
    if ($parts.Length -eq 2 -and $parts[0] -cne "latest") {
      if (-not [string]::IsNullOrEmpty($t) -and $t -cne $parts[0]) { return $null }
      $effTag = $parts[0]
    } elseif (-not [string]::IsNullOrEmpty($t)) {
      $effTag = $t
    } else {
      return $null
    }
    $fallback = "https://github.com/tynvik/sula-bio/releases/download/$effTag/$urlFile"
  } else {
    return $null
  }

  if ([string]::IsNullOrWhiteSpace($fallback) -or $fallback -eq $raw) { return $null }
  return $fallback
}

function Escape-JcsString {
  param([string]$Value)
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  for ($i = 0; $i -lt $Value.Length; $i++) {
    $ch = $Value[$i]
    $code = [int][char]$ch
    switch ($code) {
      0x22 { [void]$sb.Append('\"') }
      0x5C { [void]$sb.Append('\\') }
      0x08 { [void]$sb.Append('\b') }
      0x0C { [void]$sb.Append('\f') }
      0x0A { [void]$sb.Append('\n') }
      0x0D { [void]$sb.Append('\r') }
      0x09 { [void]$sb.Append('\t') }
      default {
        if ($code -lt 0x20) {
          [void]$sb.Append(('\u{0:x4}' -f $code))
        } else {
          [void]$sb.Append($ch)
        }
      }
    }
  }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function ConvertTo-RestrictedJcs {
  param([object]$Value)
  if ($null -eq $Value) { return "null" }
  if ($Value -is [bool]) { if ($Value) { return "true" } else { return "false" } }
  if ($Value -is [string]) { return (Escape-JcsString $Value) }
  if ($Value -is [int] -or $Value -is [long] -or $Value -is [int64]) {
    $n = [int64]$Value
    if ($n -lt -9007199254740991 -or $n -gt 9007199254740991) {
      throw "sula-bio install: integer outside Restricted JCS safe range: $n"
    }
    return $n.ToString([System.Globalization.CultureInfo]::InvariantCulture)
  }
  if ($Value -is [double] -or $Value -is [float] -or $Value -is [decimal]) {
    throw "sula-bio install: floating-point number forbidden in Restricted JCS manifest"
  }
  if ($Value -is [System.Management.Automation.PSCustomObject]) {
    $props = @($Value.PSObject.Properties)
    $keys = @($props | ForEach-Object { [string]$_.Name })
    [System.Array]::Sort($keys, [System.StringComparer]::Ordinal)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in $keys) {
      $parts.Add((Escape-JcsString $k) + ":" + (ConvertTo-RestrictedJcs $Value.PSObject.Properties[$k].Value))
    }
    return "{" + ($parts -join ",") + "}"
  }
  if ($Value -is [System.Collections.IDictionary]) {
    $keys = @($Value.Keys | ForEach-Object { [string]$_ })
    [System.Array]::Sort($keys, [System.StringComparer]::Ordinal)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in $keys) {
      $parts.Add((Escape-JcsString $k) + ":" + (ConvertTo-RestrictedJcs $Value[$k]))
    }
    return "{" + ($parts -join ",") + "}"
  }
  if ($Value -is [System.Collections.IEnumerable]) {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($item in $Value) {
      $parts.Add((ConvertTo-RestrictedJcs $item))
    }
    return "[" + ($parts -join ",") + "]"
  }
  throw "sula-bio install: unsupported JCS type: $($Value.GetType().FullName)"
}

function Compute-ManifestDigest {
  param([object]$Manifest)
  $envObj = @{}
  foreach ($prop in $Manifest.PSObject.Properties) {
    if ($prop.Name -eq "sig" -or $prop.Name -eq "signer") {
      continue
    }
    $envObj[$prop.Name] = $prop.Value
  }

  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $jcsBytes = $utf8NoBom.GetBytes((ConvertTo-RestrictedJcs $envObj))
  $domainBytes = $utf8NoBom.GetBytes("sula-bio/release@1")

  $ms = New-Object System.IO.MemoryStream
  try {
    foreach ($part in @($domainBytes, $jcsBytes)) {
      $lenBytes = [System.BitConverter]::GetBytes([uint64]$part.Length)
      if ([System.BitConverter]::IsLittleEndian) { [System.Array]::Reverse($lenBytes) }
      $ms.Write($lenBytes, 0, 8)
      $ms.Write($part, 0, $part.Length)
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
      $hash = $sha.ComputeHash($ms.ToArray())
      return "sha256:" + ([System.BitConverter]::ToString($hash).Replace("-", "").ToLowerInvariant())
    } finally {
      $sha.Dispose()
    }
  } finally {
    $ms.Dispose()
  }
}

Assert-SafeUrl $ManifestUrl

# Detect Windows architecture (amd64 / arm64).
$archRaw = $env:PROCESSOR_ARCHITECTURE
try {
  $archRaw = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
} catch {}
switch ($archRaw.ToLowerInvariant()) {
  "x64"   { $arch = "amd64" }
  "amd64" { $arch = "amd64" }
  "arm64" { $arch = "arm64" }
  default { throw "sula-bio install: unsupported Windows architecture: $archRaw" }
}
$platform = "windows/$arch"

if (-not $InsecureSkipSignature) {
  $sshKeygen = Get-Command ssh-keygen -ErrorAction SilentlyContinue
  if (-not $sshKeygen) {
    throw "sula-bio install: ssh-keygen (Windows OpenSSH Client) is required for mandatory SSHSIG verification (or pass -InsecureSkipSignature)"
  }
} else {
  [Console]::Error.WriteLine("WARNING: -InsecureSkipSignature enabled; skipping cryptographic SSHSIG verification of release manifest!")
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sula-bio-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null
$staged = $null

try {
  $manifestPath = Join-Path $workDir "latest.json"
  Write-Host "Fetching sula-bio/release@1 manifest from $ManifestUrl..."
  Invoke-WebRequest -Uri $ManifestUrl -OutFile $manifestPath -TimeoutSec 15 -UseBasicParsing

  $manifestRaw = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
  $manifest = $manifestRaw | ConvertFrom-Json

  if ($manifest.PSObject.Properties.Name -contains "crit") {
    $critVal = $manifest.crit
    if ($null -eq $critVal -or ($critVal -is [string]) -or -not ($critVal -is [System.Collections.IEnumerable]) -or @($critVal).Count -gt 0) {
      throw "sula-bio install: E_UNSUPPORTED_CRIT: unsupported critical extension in release manifest"
    }
  }
  if ($manifest.format -ne "sula-bio/release@1") {
    throw "sula-bio install: unexpected manifest format: $($manifest.format)"
  }
  if ([int64]$manifest.release_seq -le 0) {
    throw "sula-bio install: invalid release_seq: $($manifest.release_seq)"
  }
  if ([string]::IsNullOrWhiteSpace($manifest.expires) -or -not ([string]$manifest.expires).EndsWith("Z")) {
    throw "sula-bio install: manifest expires must be RFC 3339 UTC timestamp ending in Z"
  }
  $expTime = [DateTimeOffset]::Parse([string]$manifest.expires, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
  if ([DateTimeOffset]::UtcNow -ge $expTime) {
    throw "sula-bio install: manifest expired at $($manifest.expires) (freeze protection)"
  }
  if ($manifest.next_digest -notmatch '^sha256:[0-9a-f]{64}$') {
    throw "sula-bio install: manifest missing valid sha256:<64hex> next_digest"
  }

  $platProp = $manifest.platforms.PSObject.Properties[$platform]
  if (-not $platProp) {
    throw "sula-bio install: platform $platform not found in release manifest"
  }
  $art = $platProp.Value
  $artFilename = [string]$art.filename
  if ([string]::IsNullOrWhiteSpace($artFilename) -or $artFilename -notmatch '^[A-Za-z0-9._-]+$' -or $artFilename.Contains("..")) {
    throw "sula-bio install: invalid artifact filename: $artFilename"
  }
  if ($null -eq $art.size -or $art.size -is [bool] -or $art.size -is [double] -or $art.size -is [float] -or $art.size -is [decimal]) {
    throw "sula-bio install: invalid artifact size: $($art.size)"
  }
  $artSize = [int64]$art.size
  if (-not ($artSize -gt 0 -and $artSize -le 67108864)) {
    throw "sula-bio install: artifact size out of bounds (1..67108864): $artSize"
  }
  if ($art.sha256 -notmatch '^sha256:[0-9a-f]{64}$') {
    throw "sula-bio install: invalid artifact sha256: $($art.sha256)"
  }
  Assert-SafeUrl ([string]$art.url)

  # Verify signer fingerprint matches pinned root public key if present.
  $pkParts = $PubKey.Trim() -split '\s+'
  if ($pkParts.Length -lt 2 -or ($pkParts[0] -ne "ssh-ed25519" -and $pkParts[0] -ne "sk-ssh-ed25519@openssh.com")) {
    throw "sula-bio install: invalid release root SSH public key"
  }
  $pkBlob = [System.Convert]::FromBase64String($pkParts[1])
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $expectedFp = "SHA256:" + ([System.Convert]::ToBase64String($sha.ComputeHash($pkBlob))).TrimEnd("=")
  } finally {
    $sha.Dispose()
  }
  if (-not $InsecureSkipSignature -and $manifest.PSObject.Properties.Name -contains "signer" -and -not [string]::IsNullOrEmpty($manifest.signer)) {
    if ([string]$manifest.signer -ne $expectedFp) {
      throw "sula-bio install: manifest signer $($manifest.signer) does not match pinned root key $expectedFp"
    }
  }

  $digest = Compute-ManifestDigest $manifest

  if (-not $InsecureSkipSignature) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sigPath = Join-Path $workDir "manifest.sig"
    $sigText = ""
    if ($manifest.PSObject.Properties.Name -contains "sig" -and -not [string]::IsNullOrWhiteSpace($manifest.sig)) {
      $sigText = [string]$manifest.sig
    } else {
      try {
        Invoke-WebRequest -Uri "$ManifestUrl.sig" -OutFile $sigPath -UseBasicParsing
        $sigText = [System.IO.File]::ReadAllText($sigPath, $utf8NoBom)
      } catch {
        throw "sula-bio install: release manifest is unsigned (missing SSHSIG sig)"
      }
    }
    if ([string]::IsNullOrWhiteSpace($sigText)) {
      throw "sula-bio install: release manifest is unsigned (empty SSHSIG sig)"
    }
    [System.IO.File]::WriteAllText($sigPath, $sigText, $utf8NoBom)

    $allowedSignersPath = Join-Path $workDir "allowed_signers"
    [System.IO.File]::WriteAllText($allowedSignersPath, "$SshSigPrincipal $($pkParts[0]) $($pkParts[1])`n", $utf8NoBom)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $sshKeygen.Source
    $psi.Arguments = "-Y verify -f `"$allowedSignersPath`" -I $SshSigPrincipal -n $SshSigNamespace -s `"$sigPath`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $digestBytes = $utf8NoBom.GetBytes($digest)
    $proc.StandardInput.BaseStream.Write($digestBytes, 0, $digestBytes.Length)
    $proc.StandardInput.BaseStream.Close()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) {
      $errOut = $proc.StandardError.ReadToEnd()
      throw "sula-bio install: SSHSIG signature verification failed: $errOut"
    }
  }

  $manifestTag = ""
  if ($manifest.PSObject.Properties.Name -contains "tag" -and -not [string]::IsNullOrWhiteSpace($manifest.tag)) {
    $manifestTag = [string]$manifest.tag
  }
  $fallbackUrl = Get-OfficialMirrorFallbackUrl -PrimaryUrl ([string]$art.url) -ManifestUrl $ManifestUrl -Tag $manifestTag -Filename $artFilename
  $primaryTimeoutSec = if ($fallbackUrl) { 20 } else { 180 }

  $downloadPath = Join-Path $workDir $artFilename
  Write-Host "Downloading $artFilename (v$($manifest.version), $platform)..."
  try {
    Invoke-WebRequest -Uri ([string]$art.url) -OutFile $downloadPath -TimeoutSec $primaryTimeoutSec -UseBasicParsing
  } catch {
    if (Test-Path -LiteralPath $downloadPath) {
      Remove-Item -LiteralPath $downloadPath -Force -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrWhiteSpace($fallbackUrl)) {
      Assert-SafeUrl $fallbackUrl
      [Console]::Error.WriteLine("sula-bio install: primary download failed ($($_.Exception.Message)); falling back to official mirror $fallbackUrl...")
      Invoke-WebRequest -Uri $fallbackUrl -OutFile $downloadPath -TimeoutSec 180 -UseBasicParsing
    } else {
      throw
    }
  }

  $dlItem = Get-Item -LiteralPath $downloadPath -Force
  if ($dlItem.PSIsContainer -or ($dlItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "sula-bio install: downloaded artifact is not a regular file (symlink/reparse point rejected)"
  }
  $expectedHex = ([string]$art.sha256).Split(":", 2)[1].ToLowerInvariant()
  $actualHex = (Get-FileHash -Path $downloadPath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actualHex -ne $expectedHex) {
    throw "sula-bio install: SHA-256 mismatch for $artFilename (expected $expectedHex, actual $actualHex)"
  }
  $actualSize = $dlItem.Length
  if ($actualSize -ne $artSize) {
    throw "sula-bio install: size mismatch for $artFilename (expected $artSize, actual $actualSize)"
  }

  $binSource = $downloadPath
  if ($artFilename.EndsWith(".zip", [System.StringComparison]::OrdinalIgnoreCase)) {
    $extractDir = Join-Path $workDir "extract"
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    Expand-Archive -LiteralPath $downloadPath -DestinationPath $extractDir -Force
    $extractedExe = Join-Path $extractDir "sula-bio.exe"
    if (-not (Test-Path -LiteralPath $extractedExe)) {
      throw "sula-bio install: archive $artFilename does not contain sula-bio.exe"
    }
    $item = Get-Item -LiteralPath $extractedExe -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw "sula-bio install: extracted sula-bio.exe is not a regular file (symlink/reparse point rejected)"
    }
    $binSource = $extractedExe
  } else {
    $item = Get-Item -LiteralPath $binSource -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw "sula-bio install: staged sula-bio.exe source is not a regular file (symlink/reparse point rejected)"
    }
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $targetExe = Join-Path $InstallDir "sula-bio.exe"
  $oldExe = "$targetExe.old"
  $staged = Join-Path $InstallDir (".sula-bio.install." + [System.Diagnostics.Process]::GetCurrentProcess().Id + ".exe")

  Copy-Item -LiteralPath $binSource -Destination $staged -Force
  if (Test-Path $oldExe) {
    Remove-Item -Path $oldExe -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path $targetExe) {
    Move-Item -Path $targetExe -Destination $oldExe -Force
  }
  try {
    Move-Item -Path $staged -Destination $targetExe -Force
    $staged = $null
  } catch {
    if ((Test-Path $oldExe) -and -not (Test-Path $targetExe)) {
      Move-Item -Path $oldExe -Destination $targetExe -Force -ErrorAction SilentlyContinue
    }
    throw
  }
  Remove-Item -Path $oldExe -Force -ErrorAction SilentlyContinue

  Write-Host "Installed sula-bio $($manifest.version) ($platform) -> $targetExe (sha256=$actualHex)"

  if ($Setup) {
    & $targetExe setup
  }
} finally {
  if ($staged -and (Test-Path $staged)) {
    Remove-Item -Path $staged -Force -ErrorAction SilentlyContinue
  }
  if (Test-Path $workDir) {
    Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}
