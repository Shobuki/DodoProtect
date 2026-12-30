[CmdletBinding()]
param(
  [string]$Msys2Root = $(if ($env:MSYS2_ROOT) { $env:MSYS2_ROOT } else { 'C:\msys64' }),
  [ValidateSet('debug', 'release')]
  [string]$Configuration = 'release',
  [ValidatePattern('^windows-[A-Za-z0-9][A-Za-z0-9-]*$')]
  [string]$StageName = 'windows-dev'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
$msysUsrBin = Join-Path $Msys2Root 'usr\bin'
$ucrtBin = Join-Path $Msys2Root 'ucrt64\bin'
if (-not (Test-Path -LiteralPath $msysUsrBin -PathType Container) -or -not (Test-Path -LiteralPath $ucrtBin -PathType Container)) {
  throw "MSYS2 UCRT64 was not found under '$Msys2Root'. Install MSYS2 and the UCRT64 toolchain first."
}

$env:Path = "$ucrtBin;$msysUsrBin;$env:Path"
if (-not (Get-Command 'patch.exe' -ErrorAction SilentlyContinue)) {
  $gitCommand = Get-Command 'git.exe' -ErrorAction SilentlyContinue
  if ($gitCommand) {
    $gitRoot = Split-Path -Parent (Split-Path -Parent $gitCommand.Source)
    $gitUsrBin = Join-Path $gitRoot 'usr\bin'
    if (Test-Path -LiteralPath (Join-Path $gitUsrBin 'patch.exe') -PathType Leaf) {
      $env:Path = "$env:Path;$gitUsrBin"
    }
  }
}
$requiredTools = @('gcc.exe', 'ar.exe', 'make.exe', 'sh.exe', 'patch.exe', 'curl.exe', 'unzip.exe')
foreach ($tool in $requiredTools) {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
    throw "Required build tool '$tool' is missing. Install the UCRT64 compiler, MSYS2 base-devel/autotools packages, or Git for Windows for patch.exe."
  }
}

# Autotools programs in MSYS2 are POSIX shell scripts without a .exe suffix.
# The autotools crate invokes them through MSYS2 sh, so validate them there.
$env:MSYSTEM = 'UCRT64'
$env:CHERE_INVOKING = 'yes'
$bash = Join-Path $msysUsrBin 'bash.exe'
& $bash -lc 'for tool in autoconf automake libtoolize; do command -v "$tool" >/dev/null || exit 1; done'
if ($LASTEXITCODE -ne 0) {
  throw "Required MSYS2 autotools programs are missing. Install autoconf, automake, and libtool."
}

$pkgConfig = Get-Command 'pkgconf.exe' -ErrorAction SilentlyContinue
if (-not $pkgConfig) {
  $pkgConfig = Get-Command 'pkg-config.exe' -ErrorAction SilentlyContinue
}
if (-not $pkgConfig) {
  throw "pkgconf is missing from the MSYS2 PATH. Install the MSYS2 pkgconf package."
}

# Autotools invokes CC through MSYS sh, so use PATH-resolved command names
# instead of Windows backslash paths that MSYS would strip as escapes.
$env:CC_x86_64_pc_windows_gnu = 'gcc'
$env:AR_x86_64_pc_windows_gnu = 'ar'
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = (Join-Path $ucrtBin 'gcc.exe').Replace('\', '/')
$env:PKG_CONFIG = $pkgConfig.Source
$env:PKG_CONFIG_x86_64_pc_windows_gnu = $pkgConfig.Source
$env:PKG_CONFIG_ALLOW_CROSS = '1'
$env:PKG_CONFIG_PATH = "$(Join-Path $Msys2Root 'ucrt64\lib\pkgconfig');$(Join-Path $Msys2Root 'ucrt64\share\pkgconfig')"
$env:PKG_CONFIG_LIBDIR = $env:PKG_CONFIG_PATH

$pkgModules = @('libxml-2.0', 'zlib', 'liblz4', 'gnutls', 'p11-kit-1', 'hogweed', 'nettle', 'gmp')
foreach ($module in $pkgModules) {
  & $pkgConfig.Source --exists $module
  if ($LASTEXITCODE -ne 0) {
    throw "MSYS2 package metadata for '$module' is missing. Install its UCRT64 development package."
  }
}

Write-Host 'Installing Rust Windows targets if needed...'
$rustupCommand = Get-Command 'rustup.exe' -ErrorAction SilentlyContinue
if ($rustupCommand) {
  & $rustupCommand.Source target add x86_64-pc-windows-msvc x86_64-pc-windows-gnu
  if ($LASTEXITCODE -ne 0) {
    throw 'rustup could not install the Windows targets.'
  }
} else {
  $rustcCommand = Get-Command 'rustc.exe' -ErrorAction SilentlyContinue
  if (-not $rustcCommand) {
    throw 'Rust is not available on PATH. Install rustup or add a Rust toolchain to PATH.'
  }
  foreach ($target in @('x86_64-pc-windows-msvc', 'x86_64-pc-windows-gnu')) {
    $targetLib = & $rustcCommand.Source --print target-libdir --target $target
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $targetLib -PathType Container)) {
      throw "rustup is unavailable and Rust target '$target' is not installed. Install rustup or add the target first."
    }
  }
  Write-Host 'rustup is unavailable; both required Rust targets are already installed.'
}

$profileArgs = @()
$profileDirectory = 'debug'
if ($Configuration -eq 'release') {
  $profileArgs = @('--release')
  $profileDirectory = 'release'
}

Push-Location $repoRoot
try {
  Write-Host 'Building gpauth for MSVC...'
  cargo build @profileArgs -p gpauth --target x86_64-pc-windows-msvc
  if ($LASTEXITCODE -ne 0) {
    throw 'The gpauth MSVC build failed.'
  }

  Write-Host 'Building Windows preview UI for MSVC...'
  cargo build @profileArgs -p dodoprotect-ui --target x86_64-pc-windows-msvc
  if ($LASTEXITCODE -ne 0) {
    throw 'The Windows preview UI MSVC build failed.'
  }

  Write-Host 'Building gpgui-helper for MSVC...'
  cargo build @profileArgs -p gpgui-helper --target x86_64-pc-windows-msvc
  if ($LASTEXITCODE -ne 0) {
    throw 'The gpgui-helper MSVC build failed.'
  }

  Write-Host 'Building gpclient and OpenConnect for MinGW/UCRT64...'
  cargo build @profileArgs -p gpclient --target x86_64-pc-windows-gnu
  if ($LASTEXITCODE -ne 0) {
    throw 'The gpclient MinGW build failed.'
  }

  Write-Host 'Building gpservice broker core for MinGW/UCRT64...'
  cargo build @profileArgs -p gpservice --target x86_64-pc-windows-gnu
  if ($LASTEXITCODE -ne 0) {
    throw 'The gpservice MinGW build failed.'
  }

  $targetRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot 'target'))
  $stage = [System.IO.Path]::GetFullPath((Join-Path $targetRoot $StageName))
  $stageParent = [System.IO.Path]::GetFullPath((Split-Path -Parent $stage))
  if (-not [string]::Equals($stageParent, $targetRoot, [System.StringComparison]::OrdinalIgnoreCase) -or
      (Split-Path -Leaf $stage) -ne $StageName) {
    throw "Refusing to clean unexpected Windows package staging path '$stage'."
  }
  if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force
  }
  New-Item -ItemType Directory -Path $stage -Force | Out-Null
  Copy-Item -LiteralPath (Join-Path $repoRoot "target\x86_64-pc-windows-msvc\$profileDirectory\dodoprotect-ui.exe") -Destination $stage -Force
  Copy-Item -LiteralPath (Join-Path $repoRoot "target\x86_64-pc-windows-msvc\$profileDirectory\gpauth.exe") -Destination $stage -Force
  Copy-Item -LiteralPath (Join-Path $repoRoot "target\x86_64-pc-windows-gnu\$profileDirectory\gpclient.exe") -Destination $stage -Force
  Copy-Item -LiteralPath (Join-Path $repoRoot "target\x86_64-pc-windows-gnu\$profileDirectory\gpservice.exe") -Destination $stage -Force

  foreach ($asset in @('vpnc-script-win.js', 'wintun.dll')) {
    $source = Join-Path $repoRoot "target\x86_64-pc-windows-gnu\$profileDirectory\$asset"
    if (Test-Path -LiteralPath $source -PathType Leaf) {
      Copy-Item -LiteralPath $source -Destination $stage -Force
    } elseif ($asset -eq 'vpnc-script-win.js') {
      throw "OpenConnect did not stage '$asset'; the Windows VPN client cannot run without it."
    } else {
      throw "OpenConnect did not stage '$asset'. Install the MSYS2 curl/unzip packages and verify the Wintun download before building."
    }
  }

# Bundle the transitive UCRT64 runtime DLL dependencies so the staged CLI can
# run without an MSYS2 shell or a globally modified PATH.
$objdump = Join-Path $ucrtBin 'objdump.exe'
if (-not (Test-Path -LiteralPath $objdump -PathType Leaf)) {
  throw "MSYS2 objdump was not found at '$objdump'. Install the UCRT64 toolchain package."
}
$pending = [System.Collections.Generic.Queue[string]]::new()
foreach ($executable in @('dodoprotect-ui.exe', 'gpclient.exe', 'gpauth.exe', 'gpservice.exe')) {
  $pending.Enqueue((Join-Path $stage $executable))
}
$copiedDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
while ($pending.Count -gt 0) {
  $binary = $pending.Dequeue()
  $imports = & $objdump -p $binary
  if ($LASTEXITCODE -ne 0) {
    throw "Could not inspect runtime imports in '$binary'."
  }

  foreach ($line in $imports) {
    if ($line -notmatch '^\s*DLL Name:\s*(\S+)') {
      continue
    }
    $dllName = $Matches[1]
    if ($dllName -match '^(api-ms-win-|ext-ms-win-)' -or
        (Test-Path -LiteralPath (Join-Path "$env:WINDIR\System32" $dllName) -PathType Leaf)) {
      continue
    }
    if (-not $copiedDlls.Add($dllName)) {
      continue
    }

    $sourceDll = Join-Path $ucrtBin $dllName
    if (-not (Test-Path -LiteralPath $sourceDll -PathType Leaf)) {
      $sourceDll = Join-Path $msysUsrBin $dllName
    }
    if (-not (Test-Path -LiteralPath $sourceDll -PathType Leaf)) {
      throw "Runtime dependency '$dllName' for '$binary' was not found in MSYS2 UCRT64 or MSYS2 usr/bin."
    }

    $stagedDll = Join-Path $stage $dllName
    Copy-Item -LiteralPath $sourceDll -Destination $stagedDll -Force
    $pending.Enqueue($stagedDll)
  }
}

$readme = @'
DodoProtect — Experimental Windows preview

This bundle contains the Windows connection preview (dodoprotect-ui.exe),
gpclient, gpservice, gpauth, OpenConnect's Windows VPN script and Wintun driver
library, plus the runtime DLLs required by the command-line programs. Microsoft
Edge WebView2 Runtime is required by the desktop window. The Windows network
script is based on OpenConnect vpnc-scripts commit
6cdb2fe2d75be324564fe27ff85a5e1bb17a66b0, with local Windows route-cleanup and
DNS-suffix updates; split-DNS namespace policy is not configured yet. Its GPL-2.0-or-later license is in
licenses/vpnc-scripts-COPYING.GPL-2.0-or-later.

To connect, double-click dodoprotect-ui.exe and approve the Windows
administrator prompt. Enter the portal and username, enter your password when
prompted by the window, then complete SAML login in your browser. Copy the full
globalprotectcallback:// URL from the browser address bar and paste it into the
window. DodoProtect does not register this URL scheme; the installed
GlobalProtect app keeps ownership. Select whether the preview should choose a
gateway from the portal's list or automatically try gateways in priority
order. The manual list comes from the portal and is not hardcoded. Use
Disconnect to end the session. The CLI is also available from an elevated
PowerShell session:

  .\gpclient.exe connect <portal> --browser manual

Complete SAML sign-in in your browser and follow the terminal prompt. Keep the
terminal open while connected. The tunnel applies routes and DNS settings
provided by the portal to Windows. The preview also offers an individual route
for Chrome. Enable it in Routing, copy the shortcut option, and add it to the
Target field of your existing Chrome shortcut. Close all Chrome processes
before relaunching; Chrome keeps using the same profile. Only Chrome launched
with that option uses the route. Other Windows apps follow the selected routing
mode, and the Chrome route does not change Windows routes or DNS. Destinations
the VPN gateway cannot reach fail closed.
Internal non-tunnel gateway sessions use the captured physical network and do not
configure a Wintun interface. Windows route and resolver inspection uses the
built-in PowerShell NetTCPIP and DnsClient cmdlets.
The optional HIP checkbox sends device identity plus detected Windows Defender
and firewall status when the gateway requests it. Enable it only if your VPN
administrator requires a HIP report. Other Windows posture categories are not
collected yet.
Each UI session writes a JSONL diagnostic log under
%LOCALAPPDATA%\DodoProtect\logs. The UI shows the path and has an
Open diagnostics folder button. Logs include UI/authentication/gateway events,
gpclient and gpservice output, network-script outcomes, firewall-rule actions,
and Chrome route destinations, results, and byte counts. They do not contain
packet contents and do not monitor unrelated Windows applications. Passwords,
tokens, callback values, and one-time localhost sign-in URLs are redacted, but
hostnames, IP addresses, usernames, and device details may appear; review logs
before sharing.
If the window reports "Connected with network setup warning", inspect its output
before relying on internal routes or DNS. Some Windows network configuration
commands did not complete successfully.
Database and SSH applications use the selected Windows routing mode. Add a
destination IPv4 address under selected-host routing, or use the routes supplied
by the portal. The portal may provide split routes or a default route.

The preview starts gpservice.exe in brokered mode when you connect. gpservice
provides the elevated VPN session while gpclient handles portal authentication
and sends the session request over the local credential pipe and WebSocket.
The default network mode applies portal routes and DNS to Windows. To use an
SSH jump host from Termius, choose "Only selected hosts" in the Routing dialog.
Add the IPv4 addresses that should use the VPN; each gets a /32 route through
Wintun, while Windows DNS and the portal's other routes stay unchanged. You can
add or remove hosts, or switch between selected-host and portal modes, while
connected without restarting the VPN. The UI confirms success only after the
service acknowledges the change; existing SSH connections may need reconnection
if their route changes. Portal mode uses portal-supplied routes, not necessarily
all internet traffic. Open "New VPN window" in the primary window for additional
independent connections. Only one window at a time may own portal routing/DNS;
others can use selected hosts. Switch the owner to selected hosts or disconnect
it before moving portal routing/DNS to another window. The Chrome route uses a
separate local port per window. Connected reports VPN transport, not SSH health.
gpservice is launched on demand and is not installed with Windows Service
Control Manager. This preview does not include the full private DodoProtect GUI.
See bundled windows-build.md for current limitations and build instructions.
'@
Set-Content -LiteralPath (Join-Path $stage 'README-Windows.txt') -Value $readme -Encoding utf8
Copy-Item -LiteralPath (Join-Path $repoRoot 'docs\windows-build.md') -Destination (Join-Path $stage 'windows-build.md') -Force

$licenses = Join-Path $stage 'licenses'
New-Item -ItemType Directory -Path $licenses -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination (Join-Path $licenses 'DodoProtect-LICENSE') -Force
Copy-Item -LiteralPath (Join-Path $repoRoot 'crates\openconnect\deps\openconnect\COPYING.LGPL') -Destination (Join-Path $licenses 'OpenConnect-COPYING.LGPL') -Force
Copy-Item -LiteralPath (Join-Path $repoRoot 'crates\openconnect\assets\vpnc-scripts-COPYING') -Destination (Join-Path $licenses 'vpnc-scripts-COPYING.GPL-2.0-or-later') -Force

$buildDirectory = Join-Path $repoRoot "target\x86_64-pc-windows-gnu\$profileDirectory\build"
$wintunArchive = Get-ChildItem -LiteralPath $buildDirectory -Filter 'wintun-0.14.1.zip' -File -Recurse | Select-Object -First 1
if (-not $wintunArchive) {
  throw 'OpenConnect did not retain the downloaded Wintun archive needed to package its license.'
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archiveHandle = [System.IO.Compression.ZipFile]::OpenRead($wintunArchive.FullName)
try {
  $licenseEntry = $archiveHandle.GetEntry('wintun/LICENSE.txt')
  if (-not $licenseEntry) {
    throw 'The Wintun archive does not contain its LICENSE.txt file.'
  }
  $licenseInput = $licenseEntry.Open()
  $licenseOutput = [System.IO.File]::Create((Join-Path $licenses 'Wintun-LICENSE.txt'))
  try {
    $licenseInput.CopyTo($licenseOutput)
  } finally {
    $licenseOutput.Dispose()
    $licenseInput.Dispose()
  }
} finally {
  $archiveHandle.Dispose()
}

$archiveName = if ($StageName -eq 'windows-dev') {
  "dodoprotect-windows-x86_64-$Configuration.zip"
} else {
  "dodoprotect-$StageName-$Configuration.zip"
}
$archive = Join-Path $repoRoot "target\$archiveName"
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive -Force

Write-Host "Windows binaries staged at: $stage"
Write-Host "Windows preview archive created at: $archive"
} finally {
  Pop-Location
}
