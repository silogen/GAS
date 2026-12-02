# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
  GAS on native Windows: Claude Code and every command it runs are in a
  Linux microVM (OpenVMM on the Windows Hypervisor Platform), with AXIS
  enforcing inside it.

.DESCRIPTION
  gas.ps1 install   check the machine, install the npm deps, download and
                    verify the host tools, the guest image and DefenseClaw,
                    and build the harness drive: the Claude Code Linux runs,
                    for the session VM (also for the host, for HARNESS_IN_VM=0)
  gas.ps1 start     start DefenseClaw, the broker, the approver, the sandbox
                    helper and the gateway (at low integrity), which starts
                    Claude Code in the session VM, on a terminal. While the
                    ledger holds work you can resume, say which:
                    -NewWork, or -Resume <root>
                    (the start lists them otherwise). -Catalog production
                    holds every change for approval, not only a push
  gas.ps1 claude    attach to Claude Code in the session VM (Ctrl-] detaches;
                    it goes on); -Prompt types one task into it and waits for it
  gas.ps1 approve   decide held turns and commands, from a second terminal:
                    approve [list] | approve approve <id> | approve deny <id> |
                    approve stop <session>
  gas.ps1 status    what is running, and where the results are
  gas.ps1 stop      stop the gateway (syncs leases back), the helper, the
                    approver, DefenseClaw, then the broker
  gas.ps1 e2e       two Claude Code turns in a fresh session, then check the ledger
                    and what the gateway, at low integrity, can reach
  gas.ps1 check     what install would do; installs nothing
  gas.ps1 uninstall stop everything and delete GAS home (the repo stays)

  Everything goes to $env:GAS_HOME (default $env:USERPROFILE\.gas). No step
  needs administrator rights once the Windows Hypervisor Platform is on.
  HARNESS_IN_VM=0 at start runs Claude Code on the host instead, against the
  gateway's loopback port; gas.ps1 claude then runs it there.
#>
param(
  [Parameter(Position = 0)][ValidateSet("install", "check", "start", "stop", "status", "claude", "approve", "e2e", "uninstall")][string]$Command = "status",
  [string]$Prompt = "",
  [string]$From = "",
  [string]$Model = "",
  [string]$Upstream = "",
  [string]$Resume = "",
  [switch]$NewWork,
  [ValidateSet("interactive", "production")][string]$Catalog = "interactive",
  [switch]$NoDefenseClaw,
  [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Here = $PSScriptRoot
$Stack = (Resolve-Path (Join-Path $Here "..\..")).Path
$Versions = Get-Content (Join-Path $Here "versions.json") -Raw | ConvertFrom-Json
$Artifacts = Get-Content (Join-Path $Here "artifacts.json") -Raw | ConvertFrom-Json

$GasHome = if ($env:GAS_HOME) { $env:GAS_HOME } else { Join-Path $env:USERPROFILE ".gas" }
$Vmm = Join-Path $GasHome "vmm"
$Dl = Join-Path $GasHome "downloads"
$Dc = Join-Path $GasHome "defenseclaw"
$Run = Join-Path $GasHome "run"
$Logs = Join-Path $GasHome "logs"
$ClaudeDir = Join-Path $GasHome "claude-code"
$ClaudeVersion = [regex]::Match((Get-Content (Join-Path $Stack "platforms\halo\versions.env") -Raw), 'CLAUDE_CODE_VERSION:=([0-9][0-9.]*)\}').Groups[1].Value
$Data = if ($env:GAS_DATA) { $env:GAS_DATA } else { Join-Path $GasHome "data" }
$Port = if ($env:GATEWAY_PORT) { [int]$env:GATEWAY_PORT } else { 13400 }
$DcPort = if ($env:DEFENSECLAW_PORT) { [int]$env:DEFENSECLAW_PORT } else { 18970 }
$Pipe = "\\.\pipe\gas-sandbox-$env:USERNAME"
$HelperGwPipe = "\\.\pipe\gas-sandbox-gateway-$env:USERNAME"
$GwPipe = "\\.\pipe\gas-gateway-$env:USERNAME"
$Harness = Join-Path $Vmm "harness.ext4"
# Claude Code runs in the session VM unless HARNESS_IN_VM=0 asks for the host.
$InVm = "$env:HARNESS_IN_VM".Trim() -ne "0"
# The gateway runs at low integrity and reaches only $HelperGwPipe (the
# helper's API without attach_terminal), $GwPipe (its own) and the two pipes
# the helper relays at low ($ApproverPipe, $BrokerPipe); the approver and the
# broker serve them on the medium pipes behind. $Pipe, which gas.cmd claude
# attaches the terminal on, stays medium: no low process can serve it.
$ApproverPipe = "\\.\pipe\gas-approver-gateway-$env:USERNAME"
$ApproverPrivate = "\\.\pipe\gas-approver-relayed-$env:USERNAME"
$AdminPipe = "\\.\pipe\gas-approver-admin-$env:USERNAME"
$BrokerPipe = "\\.\pipe\gas-broker-gateway-$env:USERNAME"
$BrokerPrivate = "\\.\pipe\gas-broker-relayed-$env:USERNAME"
$BrokerHelperPipe = "\\.\pipe\gas-broker-helper-$env:USERNAME"
$BrokerApproverPipe = "\\.\pipe\gas-broker-approver-$env:USERNAME"
$BrokerProxyPipe = "\\.\pipe\gas-broker-proxy-$env:USERNAME"
$Lemonade = if ($Upstream) { $Upstream } elseif ($env:LEMON_UPSTREAM) { $env:LEMON_UPSTREAM } else { "http://127.0.0.1:13305" }

function Say($m) { Write-Host "[gas] $m" }
# Set while Start-Gas has started daemons and is not done: a failure then
# stops them, so none is left running without a gateway.
$script:StopOnFail = $false
function Fail($m) {
  Write-Host "[gas] $m" -ForegroundColor Red
  if ($script:StopOnFail) { $script:StopOnFail = $false; Stop-Gas }
  exit 2
}

# The gateway's low token is this process's own with a low label, so from an
# elevated prompt it would keep an administrator's reads, and the broker, the
# approver and the helper would run as administrator.
function Test-Elevated {
  $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
$ElevatedMsg = "this prompt runs as administrator: run gas.cmd from one that does not"

# --- checks ------------------------------------------------------------------

# Asks the API OpenVMM uses rather than the feature list: on Windows 11 the
# Virtual Machine Platform feature alone can provide it.
function Get-Whp {
  if (-not (Test-Path "$env:SystemRoot\System32\WinHvPlatform.dll")) { return $false }
  if (-not ("GasWhp" -as [type])) {
    Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class GasWhp {
  [DllImport("WinHvPlatform.dll")]
  static extern int WHvGetCapability(int code, out int buffer, int size, out int written);
  public static bool Present() {
    int present, written;
    return WHvGetCapability(0, out present, 4, out written) == 0 && present != 0;
  }
}
"@
  }
  try { return [GasWhp]::Present() } catch { return $false }
}

function Get-NodeExe {
  $n = Get-Command node -ErrorAction SilentlyContinue
  if (-not $n) { return $null }
  $v = (& $n.Source --version).TrimStart("v").Split(".")
  if ([int]$v[0] -lt 22 -or ([int]$v[0] -eq 22 -and [int]$v[1] -lt 15)) { return $null }
  return $n.Source
}

function Get-GitBash {
  $g = Get-Command git -ErrorAction SilentlyContinue
  if (-not $g) { return $null }
  $b = Join-Path (Split-Path (Split-Path $g.Source)) "bin\bash.exe"
  if (Test-Path $b) { return $b }
  return $null
}

function Get-Claude {
  $c = Join-Path $ClaudeDir "claude.exe"
  $f = Join-Path $ClaudeDir "installed-from"
  if ((Test-Path $c) -and (Test-Path $f) -and "$(Get-Content $f -Raw)".Trim() -eq $Versions.claude_code_win32.integrity) { return $c }
  return $null
}

function Get-ClaudeVersion([string]$c) {
  if (-not $c) { return "" }
  return ("$(& $c --version 2>$null)".Trim() -split ' ')[0]
}

# For HARNESS_IN_VM=0: the Claude Code release Linux runs, as a Windows
# program in GAS home, so the tool lists meet the tools they were written for:
# npm's win32-x64 package (one claude.exe), checked against versions.json
# before anything in it runs, as the session VM's is. npm does not install
# it, so no install script runs.
function Install-Claude {
  $ErrorActionPreference = "Continue"
  $p = $Versions.claude_code_win32
  if ($p.version -ne $ClaudeVersion) { Fail "versions.json pins Claude Code $($p.version) for the host, platforms\halo\versions.env $ClaudeVersion" }
  if (-not (Get-Claude)) {
    $tgz = Get-NpmPackage "claude-code-win32-x64" $p
    New-Item -ItemType Directory -Force -Path $ClaudeDir | Out-Null
    Remove-Item -LiteralPath (Join-Path $ClaudeDir "installed-from") -ErrorAction SilentlyContinue
    & tar.exe -xzf $tgz -C $ClaudeDir --strip-components=1 package/claude.exe
    if ($LASTEXITCODE -ne 0) { Fail "tar could not unpack claude.exe from $tgz" }
    Set-Content -Path (Join-Path $ClaudeDir "installed-from") -Value $p.integrity -Encoding ascii
  }
  $v = Get-ClaudeVersion (Get-Claude)
  if ($v -ne $ClaudeVersion) { Fail "Claude Code in $ClaudeDir is $v, not $ClaudeVersion" }
  Say "Claude Code ${v} on the host: installed"
}

# npm's tarball of @anthropic-ai/<name> at $pin.version, from the downloads,
# install -From or the registry, checked against $pin.integrity.
function Get-NpmPackage([string]$name, $pin) {
  $file = "$name-$($pin.version).tgz"
  $tgz = Join-Path $Dl $file
  New-Item -ItemType Directory -Force -Path $Dl | Out-Null
  if ((Test-Path $tgz) -and (Get-Integrity $tgz) -eq $pin.integrity) { return $tgz }
  if ($From -and (Test-Path (Join-Path $From $file))) { Copy-Item (Join-Path $From $file) $tgz -Force }
  else {
    $reg = if ($env:NPM_CONFIG_REGISTRY) { $env:NPM_CONFIG_REGISTRY.TrimEnd("/") } else { "https://registry.npmjs.org" }
    Say "downloading $reg/@anthropic-ai/$name/-/$file"
    Invoke-WebRequest -UseBasicParsing -Uri "$reg/@anthropic-ai/$name/-/$file" -OutFile $tgz
  }
  $got = Get-Integrity $tgz
  if ($got -ne $pin.integrity) { Remove-Item $tgz -Force; Fail "$file is $got, versions.json pins $($pin.integrity); install -From <dir> takes it from a dir that has it" }
  return $tgz
}

function Get-VmRoot {
  if ($env:GAS_VM_DIR) { return $env:GAS_VM_DIR }
  $d = Join-Path $GasHome "vm"
  # OpenVMM's vsock path is <vm dir>\sbx-<16 hex>\vsock plus a 45-byte suffix; AF_UNIX allows 107.
  if (($d.Length + 27 + 45) -le 107) { return $d }
  return Join-Path $env:SystemDrive ("gasvm-" + ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($env:USERNAME))) -replace "-", "").Substring(0, 8).ToLower())
}

# The VM dir, made the user's alone when it is outside GAS home: any local
# user can make a folder in C:\, so one that is there already is used only
# when it is the user's own folder, not a link.
function New-VmRoot {
  $vr = Get-VmRoot
  if (-not (Test-Path $vr)) { New-Item -ItemType Directory -Force -Path $vr | Out-Null }
  if ($vr -notlike "$GasHome*") {
    $item = Get-Item -LiteralPath $vr -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Fail "$vr is a link: remove it, or set GAS_VM_DIR to a short folder of your own" }
    $owner = (Get-Acl -LiteralPath $vr).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
      Fail "$vr belongs to $owner, not you: remove it, or set GAS_VM_DIR to a short folder of your own"
    }
    & icacls.exe $vr /inheritance:r /grant:r "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "icacls could not make $vr yours alone" }
  }
  return $vr
}

function Get-Model {
  if ($Model) { return $Model }
  if ($env:GAS_MODEL) { return $env:GAS_MODEL }
  try { $h = Invoke-RestMethod -TimeoutSec 3 "$Lemonade/api/v1/health"; if ($h.model_loaded) { return $h.model_loaded } } catch { return "" }
  try {
    $d = @((Invoke-RestMethod -TimeoutSec 3 "$Lemonade/api/v1/models").data | Where-Object { $_.downloaded -ne $false })
    if ($d.Count -eq 1) { return $d[0].id }
  } catch {}
  return ""
}

function Show-Check {
  $ok = $true
  $os = [Environment]::OSVersion.Version
  $ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
  Say "Windows $($os.Major).$($os.Minor).$($os.Build).$ubr (tested: 10.0.26100, Windows 11 24H2)"
  if (Test-Elevated) { $ok = $false; Say $ElevatedMsg }
  if (Get-Whp) { Say "Windows Hypervisor Platform: on" } else {
    $ok = $false
    Say "Windows Hypervisor Platform: not available. An administrator runs this once, then reboots:"
    Say "  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform"
    Say "  (virtualization must also be on in the firmware; a managed device may forbid it)"
  }
  $n = Get-NodeExe
  if ($n) { Say "Node: $(& $n --version) ($n)" } else { $ok = $false; Say "Node 22.15 or later: missing. winget install OpenJS.NodeJS.LTS" }
  $b = Get-GitBash
  if ($b) { Say "Git Bash: $b" } else { $ok = $false; Say "Git for Windows: missing (Claude Code needs its bash). winget install Git.Git" }
  $hv = Get-HarnessVersion
  if ($hv) { Say "Claude Code in the session VM: $hv ($Harness)" } else {
    Say "Claude Code ${ClaudeVersion} for the session VM: no harness drive built for this release; install builds $Harness"
  }
  $c = Get-Claude; $cv = Get-ClaudeVersion $c
  if ($cv -eq $ClaudeVersion) { Say "Claude Code on the host (HARNESS_IN_VM=0): $cv ($c)" } else {
    Say "Claude Code ${ClaudeVersion} on the host (HARNESS_IN_VM=0): $(if ($cv) { "found $cv" } else { 'not installed' }); install with HARNESS_IN_VM=0 puts it in $ClaudeDir"
  }
  $m = Get-Model
  if ($m) { Say "Model: $m at $Lemonade" } else { Say "Model: none answering at $Lemonade (start Lemonade with a model, or pass -Upstream and -Model)" }
  $vr = Get-VmRoot
  Say "GAS home: $GasHome; VM dir: $vr"
  if (Test-Path (Join-Path $Vmm "installed.json")) { Say "installed: $((Get-Content (Join-Path $Vmm 'installed.json') -Raw | ConvertFrom-Json).tag)" } else { Say "installed: no" }
  return $ok
}

# --- install -----------------------------------------------------------------

# A GitHub token for a private repo's release: GITHUB_TOKEN, else gh's, else
# the one Git for Windows stores. Never prompts.
function Get-GitHubToken {
  $ErrorActionPreference = "Continue"
  if ($env:GITHUB_TOKEN) { return $env:GITHUB_TOKEN }
  if (Get-Command gh -ErrorAction SilentlyContinue) {
    $t = (& gh auth token 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -eq 0 -and $t) { return $t }
  }
  if (Get-Command git -ErrorAction SilentlyContinue) {
    $env:GCM_INTERACTIVE = "never"; $env:GIT_TERMINAL_PROMPT = "0"
    $out = "protocol=https`nhost=github.com`n`n" | & git -c credential.interactive=false credential fill 2>$null
    $t = ($out | Where-Object { $_ -like "password=*" } | Select-Object -First 1)
    if ($t) { return $t.Substring(9) }
  }
  return $null
}

function Save-Release($base, $name, $dst) {
  Say "downloading $base/$name"
  if ($base -notmatch '^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)$') {
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $dst; return
  }
  $repo, $tag = $Matches[1], $Matches[2]
  $token = Get-GitHubToken
  if (-not $token) {
    try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $dst; return }
    catch { Fail "cannot download $name from $repo; for a private repo, sign in with gh (gh auth login) or set GITHUB_TOKEN" }
  }
  $h = @{ Authorization = "Bearer $token"; "User-Agent" = "gas.ps1" }
  try { $rel = Invoke-RestMethod -UseBasicParsing -Headers $h -Uri "https://api.github.com/repos/$repo/releases/tags/$tag" }
  catch { Fail "release $tag not found in $repo with your GitHub credentials ($($_.Exception.Message))" }
  $asset = $rel.assets | Where-Object { $_.name -eq $name } | Select-Object -First 1
  if (-not $asset) { Fail "release $tag in $repo has no $name" }
  $h.Accept = "application/octet-stream"
  Invoke-WebRequest -UseBasicParsing -Headers $h -Uri $asset.url -OutFile $dst
}

function Get-Artifact($name, $sha) {
  New-Item -ItemType Directory -Force -Path $Dl | Out-Null
  $dst = Join-Path $Dl $name
  if ((Test-Path $dst) -and ((Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower() -eq $sha)) { return $dst }
  $base = if ($From) { $From } elseif ($env:GAS_RELEASE_URL) { $env:GAS_RELEASE_URL } else { $Artifacts.base_url }
  $local = Test-Path $base -PathType Container
  if ($local) { Copy-Item (Join-Path $base $name) $dst -Force }
  else { Save-Release $base $name $dst }
  $got = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
  if ($got -ne $sha) {
    $size = (Get-Item $dst).Length
    Remove-Item $dst -Force
    $why = if ($local) { "" } else { "; a proxy that cuts the download short also gives this (on the AMD network Zscaler does it to the host tools, see platforms\windows\README.md): take the archive from a machine that has it with install -From <dir>" }
    Fail "$name sha256 $got ($size bytes), artifacts.json pins $sha$why"
  }
  return $dst
}

function Install-Vmm {
  $ErrorActionPreference = "Continue"  # native stderr is not an error in Windows PowerShell 5.1
  New-Item -ItemType Directory -Force -Path $Vmm | Out-Null
  foreach ($a in $Artifacts.archives) {
    $f = Get-Artifact $a.name $a.sha256
    $need = $false
    foreach ($p in $a.files.PSObject.Properties) {
      $t = Join-Path $Vmm $p.Name
      if (-not (Test-Path $t) -or (Get-FileHash -Algorithm SHA256 $t).Hash.ToLower() -ne $p.Value) { $need = $true }
    }
    if ($need) {
      Say "unpacking $($a.name)"
      & tar.exe -xzf $f -C $Vmm
      if ($LASTEXITCODE -ne 0) { Fail "tar could not unpack $($a.name)" }
    }
    foreach ($p in $a.files.PSObject.Properties) {
      $got = (Get-FileHash -Algorithm SHA256 (Join-Path $Vmm $p.Name)).Hash.ToLower()
      if ($got -ne $p.Value) { Fail "$($p.Name) sha256 $got, artifacts.json pins $($p.Value)" }
    }
  }
  @{ tag = $Artifacts.tag; archives = (Get-PinnedArchives $Artifacts) } | ConvertTo-Json | Set-Content -Path (Join-Path $Vmm "installed.json") -Encoding ascii
  Say "host tools and guest image $($Artifacts.tag): verified"
}

function Get-PinnedArchives($doc) {
  (@($doc.archives) | ForEach-Object { "$($_.name)=$($_.sha256)" } | Sort-Object) -join ";"
}

# npm's integrity for a file: sha512-<base64>.
function Get-Integrity([string]$f) {
  $s = [IO.File]::OpenRead($f)
  try { return "sha512-" + [Convert]::ToBase64String([Security.Cryptography.SHA512]::Create().ComputeHash($s)) } finally { $s.Dispose() }
}

# What the harness drive was built from: the package versions.json pins, and
# the release whose helper and guest built and ran it.
function Get-HarnessSource { "$($Versions.claude_code_linux.integrity) $(Get-PinnedArchives $Artifacts)" }

# The version Claude Code on the harness drive printed in the VM, if the drive
# was built from what this clone pins.
function Get-HarnessVersion {
  $f = Join-Path $Vmm "harness.json"
  if (-not (Test-Path $Harness) -or -not (Test-Path $f)) { return "" }
  $h = Get-Content $f -Raw | ConvertFrom-Json
  if ($h.built_from -ne (Get-HarnessSource)) { return "" }
  return $h.version
}

# The Claude Code Linux runs, for the session VM: npm's linux-x64 package (one
# ELF), checked against versions.json, written onto a copy of the workspace
# template by a VM the helper boots, then run there (ovmm-helper
# -make-harness). Windows has no mkfs; the guest's ext4 does the writing.
function Install-Harness {
  $ErrorActionPreference = "Continue"
  $c = $Versions.claude_code_linux
  if ($c.version -ne $ClaudeVersion) { Fail "versions.json pins Claude Code $($c.version) for the session VM, platforms\halo\versions.env $ClaudeVersion" }
  $hv = Get-HarnessVersion
  if ($hv) { Say "harness drive: Claude Code $hv"; return }
  if (PidOf "helper") { Fail "the sandbox helper is running, and its VMs hold the harness drive: gas.ps1 stop, then install" }
  $tgz = Get-NpmPackage "claude-code-linux-x64" $c
  $log = Join-Path $Logs "make-harness.log"
  Say "building the harness drive: a VM writes Claude Code $($c.version) onto it, another runs it (about a minute)"
  $said = "$(& (Join-Path $Vmm 'ovmm-helper.exe') -dir $Vmm -vms (New-VmRoot) -make-harness $tgz -harness $Harness 2> $log)".Trim()
  if ($LASTEXITCODE -ne 0) { Get-Content $log -Tail 20 | Write-Host; Fail "the harness drive was not built; see $log" }
  @{ version = $said; built_from = (Get-HarnessSource) } | ConvertTo-Json | Set-Content -Path (Join-Path $Vmm "harness.json") -Encoding ascii
  Say "harness drive: Claude Code $said"
}

# The helper and guest speak the protocol of the commit that pinned them, so
# a clone that pins another release must not start on the installed one.
function Assert-InstalledMatchesClone {
  $f = Join-Path $Vmm "installed.json"
  if (-not (Test-Path $f)) { Fail "not installed: run gas.ps1 install" }
  $inst = Get-Content $f -Raw | ConvertFrom-Json
  if ($inst.archives -ne (Get-PinnedArchives $Artifacts)) {
    Fail "installed $($inst.tag) is not the release this clone pins ($($Artifacts.tag)): run gas.ps1 install"
  }
}

function Install-DefenseClaw {
  $ErrorActionPreference = "Continue"
  $v = $Versions.defenseclaw
  $bin = Join-Path $Dc "bin\defenseclaw-gateway.exe"
  $zip = Join-Path $Dl "defenseclaw-$($v.version)-windows-amd64.zip"
  New-Item -ItemType Directory -Force -Path $Dl, $Dc | Out-Null
  if (-not ((Test-Path $zip) -and (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower() -eq $v.sha256)) {
    Say "downloading DefenseClaw $($v.version)"
    Invoke-WebRequest -UseBasicParsing -Uri "$($v.releases)/download/$($v.version)/defenseclaw-$($v.version)-windows-amd64.zip" -OutFile $zip
    $got = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
    if ($got -ne $v.sha256) { Remove-Item $zip -Force; Fail "DefenseClaw zip sha256 $got, versions.json pins $($v.sha256)" }
  }
  $stamp = Join-Path $Dc "bin\version"
  if (-not (Test-Path $bin) -or "$(Get-Content $stamp -Raw -ErrorAction SilentlyContinue)".Trim() -ne $v.version) {
    # Windows keeps a running program's file: an old one left here would be stamped as the new version.
    Remove-Item -Recurse -Force (Join-Path $Dc "bin") -ErrorAction SilentlyContinue
    if (Test-Path (Join-Path $Dc "bin")) { Fail "could not remove the old DefenseClaw in $(Join-Path $Dc 'bin'); is it running? gas.ps1 stop, then install again" }
    try {
      Expand-Archive -Path $zip -DestinationPath (Join-Path $Dc "bin") -ErrorAction Stop
      $inner = Get-ChildItem -Recurse -Filter defenseclaw-gateway.exe (Join-Path $Dc "bin") | Select-Object -First 1
      if (-not $inner) { Fail "no defenseclaw-gateway.exe in the DefenseClaw zip" }
      if ($inner.DirectoryName -ne (Join-Path $Dc "bin")) { Get-ChildItem $inner.DirectoryName | Move-Item -Destination (Join-Path $Dc "bin") -ErrorAction Stop }
    } catch { Fail "could not unpack DefenseClaw $($v.version): $($_.Exception.Message)" }
    Set-Content -Path $stamp -Value $v.version -NoNewline -Encoding ascii
  }
  # The release carries no rule packs; they come from the same tag of the source repo.
  $src = Join-Path $Dc "src"
  if (-not (Test-Path (Join-Path $src "policies\guardrail\default"))) {
    Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue
    # schannel: the Windows certificate store, which knows a corporate TLS proxy's root.
    & git -c http.sslBackend=schannel clone -q --filter=blob:none --no-checkout $v.git $src
    if ($LASTEXITCODE -ne 0) { Fail "could not clone $($v.git)" }
    & git -C $src sparse-checkout set policies
  }
  if ("$(& git -C $src rev-parse HEAD 2>$null)".Trim() -ne $v.commit) {
    & git -C $src cat-file -e "$($v.commit)^{commit}" 2>$null
    if ($LASTEXITCODE -ne 0) { & git -c http.sslBackend=schannel -C $src fetch -q --filter=blob:none --tags origin }
    & git -c http.sslBackend=schannel -C $src checkout -q $v.commit
    if ($LASTEXITCODE -ne 0) { Fail "could not check out DefenseClaw $($v.commit)" }
  }
  $head = (& git -C $src rev-parse HEAD).Trim()
  if ($head -ne $v.commit) { Fail "DefenseClaw policies at $head, versions.json pins $($v.commit)" }
  Say "DefenseClaw $($v.version): verified"
}

function Install-Npm {
  $ErrorActionPreference = "Continue"
  $n = Get-NodeExe
  $npm = Join-Path (Split-Path $n) "npm.cmd"
  Push-Location $Stack
  try {
    $env:NODE_OPTIONS = "--use-system-ca"
    & $npm ci --no-audit --no-fund *> (Join-Path $Logs "npm-ci.log")
    if ($LASTEXITCODE -ne 0) { Fail "npm ci failed; see $(Join-Path $Logs 'npm-ci.log')" }
    & $n -e "const D = require('better-sqlite3'); new D(':memory:').prepare('select 1').get()"
    if ($LASTEXITCODE -ne 0) { Fail "better-sqlite3 does not load under $(& $n --version)" }
  } finally { Remove-Item Env:NODE_OPTIONS -ErrorAction SilentlyContinue; Pop-Location }
  Say "npm deps: installed"
}

# --- start / stop ------------------------------------------------------------

function PidOf($name) {
  $f = Join-Path $Run "$name.pid"
  if (-not (Test-Path $f)) { return $null }
  $p = Get-Process -Id ([int](Get-Content $f)) -ErrorAction SilentlyContinue
  if ($p) { return $p.Id }
  Remove-Item $f -Force
  return $null
}

function Wait-Until([scriptblock]$ok, [int]$seconds, [int]$watchPid, [string]$what, [string]$log) {
  $end = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $end) {
    if (& $ok) { return }
    if ($watchPid -and -not (Get-Process -Id $watchPid -ErrorAction SilentlyContinue)) {
      if ($log -and (Test-Path $log)) { Get-Content $log -Tail 20 | Write-Host }
      Fail "$what exited"
    }
    Start-Sleep -Milliseconds 200
  }
  if ($log -and (Test-Path $log)) { Get-Content $log -Tail 20 | Write-Host }
  Fail "$what not ready after $seconds s"
}

# Start-Process hands the child every inheritable handle we hold, the
# caller's stdout pipe included, so a daemon started that way keeps the
# caller of gas.ps1 start waiting until it exits. This passes only NUL and
# the two log files. -Low starts it at low integrity, as Linux runs the
# gateway under an account of its own: it can then write only what is
# labelled low, and reach only pipes that are (Set-LowLabel, the helper's).
function Start-Daemon([string]$exe, [string[]]$argv, [string]$out, [string]$err, [string]$cwd, [switch]$Low) {
  if (-not ("GasSpawn" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class GasSpawn {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
  struct STARTUPINFO {
    public int cb; public string lpReserved, lpDesktop, lpTitle;
    public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
  }
  [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO si; public IntPtr attrs; }
  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int pid, tid; }
  [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr sd; public bool inherit; }
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, int flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
  [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, int flags, IntPtr attr, IntPtr val, IntPtr size, IntPtr prev, IntPtr ret);
  [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern IntPtr CreateFileW(string name, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disposition, uint flags, IntPtr template);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [StructLayout(LayoutKind.Sequential)] struct SID_AND_ATTRIBUTES { public IntPtr sid; public int attrs; }
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, int access, out IntPtr tok);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool DuplicateTokenEx(IntPtr tok, int access, IntPtr sa, int level, int type, out IntPtr dup);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string s, out IntPtr sid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern int GetLengthSid(IntPtr sid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool SetTokenInformation(IntPtr tok, int cls, ref SID_AND_ATTRIBUTES info, int len);
  [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool CreateProcessAsUserW(IntPtr tok, string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, int flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
  // This process's token at low integrity (S-1-16-4096).
  static IntPtr LowToken() {
    IntPtr tok, dup, sid;
    // TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT
    const int access = 0x1 | 0x2 | 0x8 | 0x80;
    if (!OpenProcessToken(GetCurrentProcess(), access, out tok)) throw new Win32Exception();
    try {
      // SecurityImpersonation, TokenPrimary
      if (!DuplicateTokenEx(tok, access, IntPtr.Zero, 2, 1, out dup)) throw new Win32Exception();
    } finally { CloseHandle(tok); }
    if (!ConvertStringSidToSidW("S-1-16-4096", out sid)) throw new Win32Exception();
    try {
      // TokenIntegrityLevel, SE_GROUP_INTEGRITY
      var label = new SID_AND_ATTRIBUTES { sid = sid, attrs = 0x20 };
      if (!SetTokenInformation(dup, 25, ref label, Marshal.SizeOf(typeof(SID_AND_ATTRIBUTES)) + GetLengthSid(sid))) throw new Win32Exception();
    } finally { LocalFree(sid); }
    return dup;
  }
  static IntPtr Open(string path, uint access, uint disposition) {
    var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), inherit = true };
    IntPtr h = CreateFileW(path, access, 3, ref sa, disposition, 0x80, IntPtr.Zero);
    if (h == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error(), path);
    return h;
  }
  public static int Start(string exe, string cmdline, string cwd, string outPath, string errPath, bool low) {
    IntPtr[] hs = { Open("NUL", 0x80000000, 3), Open(outPath, 0x40000000, 2), Open(errPath, 0x40000000, 2) };
    IntPtr size = IntPtr.Zero, list = IntPtr.Zero, arr = Marshal.AllocHGlobal(IntPtr.Size * 3), tok = IntPtr.Zero;
    try {
      for (int i = 0; i < 3; i++) Marshal.WriteIntPtr(arr, i * IntPtr.Size, hs[i]);
      InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
      list = Marshal.AllocHGlobal(size);
      if (!InitializeProcThreadAttributeList(list, 1, 0, ref size)) throw new Win32Exception();
      if (!UpdateProcThreadAttribute(list, 0, new IntPtr(0x20002), arr, new IntPtr(IntPtr.Size * 3), IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception();
      var si = new STARTUPINFOEX();
      si.si.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
      si.si.dwFlags = 0x101;
      si.si.hStdInput = hs[0]; si.si.hStdOutput = hs[1]; si.si.hStdError = hs[2];
      si.attrs = list;
      PROCESS_INFORMATION pi;
      // EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE (hidden): console-interrupt needs a console to send Ctrl+C to.
      const int flags = 0x80010;
      bool ok;
      if (low) {
        tok = LowToken();
        ok = CreateProcessAsUserW(tok, exe, new StringBuilder(cmdline), IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref si, out pi);
      } else {
        ok = CreateProcessW(exe, new StringBuilder(cmdline), IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, cwd, ref si, out pi);
      }
      if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error(), exe);
      CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
      return pi.pid;
    } finally {
      if (tok != IntPtr.Zero) CloseHandle(tok);
      if (list != IntPtr.Zero) { DeleteProcThreadAttributeList(list); Marshal.FreeHGlobal(list); }
      Marshal.FreeHGlobal(arr);
      foreach (var h in hs) CloseHandle(h);
    }
  }
}
"@
  }
  $q = { param($a) if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a } }
  $line = (@($exe) + @($argv) | ForEach-Object { & $q $_ }) -join " "
  if (-not $cwd) { $cwd = (Get-Location).Path }
  $id = [GasSpawn]::Start($exe, $line, $cwd, $out, $err, [bool]$Low)
  return [pscustomobject]@{ Id = $id }
}

# Lets a low-integrity process (the gateway) write below $dir, existing
# files included; everything else of the desk user's stays medium.
function Set-LowLabel([string]$dir) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  # What is created below a labelled directory inherits the label.
  if ("$(& icacls $dir)" -match "Mandatory Label\\Low Mandatory Level:\(OI\)\(CI\)") { return }
  & icacls $dir /setintegritylevel "(OI)(CI)L" /T /C /Q | Out-Null
  if ($LASTEXITCODE -ne 0) { Fail "could not label $dir low (icacls exit $LASTEXITCODE)" }
}

# The state root: lease directories, with the gateway's marks beside it
# (<root>.heads, .in-sandbox, .project), all in the directory the gateway may
# write. The ledger stays outside it, in $data.
function Get-StateRoot([string]$data) { Join-Path $data "gateway\state" }

# The work this session's start offered to resume instead of binding
# (axis.lineage.resume_offer), one line each; nothing when it offered none.
function Get-ResumeOffer([string]$ledger, [string]$session) {
  # No double quote: Windows PowerShell does not pass one to a program intact.
  $q = @'
const db = new (require('better-sqlite3'))(process.argv[1], { readonly: true });
const row = db.prepare(`SELECT data FROM events WHERE event = 'axis.lineage.resume_offer' AND json_extract(data, '$.identity.session') = ? ORDER BY id DESC LIMIT 1`).get(process.argv[2]);
const when = (s) => (Number.isFinite(s) ? new Date(s * 1000).toISOString().slice(0, 16).replace('T', ' ') : '?');
for (const c of row ? JSON.parse(row.data).candidates ?? [] : []) console.log(`${c.lease_id}  last active ${when(c.last_active)}, started ${when(c.started_at)}`);
'@
  Push-Location $Stack
  try { return @(& (Get-NodeExe) -e $q $ledger $session) } finally { Pop-Location }
}

# An earlier gas.ps1 kept the gateway's files beside the ledger, in $data:
# the state root and its marks, and what it keeps beside its AUDIT_DB (the
# agent id, composed policies, the resume wallet).
function Move-GatewayFiles([string]$data) {
  $gw = Join-Path $data "gateway"
  New-Item -ItemType Directory -Force -Path $gw | Out-Null
  $moved = @()
  foreach ($name in "state", "state.heads", "state.in-sandbox", "state.project", "audit.agents", "audit.policies", "audit.wallet.json") {
    $old = Join-Path $data $name; $new = Join-Path $gw $name
    if ((Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $new)) {
      Move-Item -LiteralPath $old -Destination $new -ErrorAction Stop
      $moved += $name
    }
  }
  if ($moved) { Say "moved the gateway's $($moved -join ', ') from $data to $gw" }
  New-Item -ItemType Directory -Force -Path (Get-StateRoot $data) | Out-Null
}

function Test-Port($p) {
  $c = New-Object System.Net.Sockets.TcpClient
  try { $c.Connect("127.0.0.1", $p); return $true } catch { return $false } finally { $c.Close() }
}

function Start-DefenseClaw {
  $ErrorActionPreference = "Continue"
  if (PidOf "defenseclaw") { return }
  $bin = Join-Path $Dc "bin\defenseclaw-gateway.exe"
  $h = Join-Path $Dc "home"; $tok = Join-Path $h "token"
  New-Item -ItemType Directory -Force -Path (Join-Path $h "home") | Out-Null
  if (-not (Test-Path $tok)) {
    $b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    Set-Content -Path $tok -Value (($b | ForEach-Object { $_.ToString("x2") }) -join "") -NoNewline -Encoding ascii
  }
  $pol = Join-Path $h "policies"; $pack = Join-Path $pol "guardrail\amd"
  Remove-Item -Recurse -Force $pol -ErrorAction SilentlyContinue
  Copy-Item -Recurse (Join-Path $Dc "src\policies") $pol
  Copy-Item -Recurse (Join-Path $pol "guardrail\default") $pack
  Copy-Item (Join-Path $Stack "platforms\halo\defenseclaw\rules\amd.yaml") (Join-Path $pack "rules\amd.yaml") -Force
  $v = & $bin rulepack validate --dir $pack --json 2>&1 | Out-String
  $digest = (($v | ConvertFrom-Json).summary.files_digest) -replace '^sha256:', ''
  if (-not $digest) { Write-Host $v; Fail "the AMD rule pack does not validate" }
  $packY = $pack -replace '\\', '/'
@"
config_version: 8
claw:
  mode: claudecode
guardrail:
  enabled: true
  connector: claudecode
  scanner_mode: local
  mode: action
  rule_pack: amd
  custom_packs:
    amd:
      path: $packY
      digest: sha256:$digest
  detection_strategy: regex_only
  port: $($DcPort + 1)
  hilt:
    enabled: true
    min_severity: HIGH
gateway:
  host: 127.0.0.1
  api_bind: 127.0.0.1
  api_port: $DcPort
"@ | Set-Content -Path (Join-Path $h "config.yaml") -Encoding ascii
  $saved = @{ DEFENSECLAW_HOME = $env:DEFENSECLAW_HOME; HOME = $env:HOME; USERPROFILE = $env:USERPROFILE }
  $env:DEFENSECLAW_HOME = $h; $env:DEFENSECLAW_GATEWAY_TOKEN = (Get-Content $tok -Raw).Trim()
  $env:HOME = Join-Path $h "home"; $env:USERPROFILE = Join-Path $h "home"
  try {
    $p = Start-Daemon $bin @() (Join-Path $Logs "defenseclaw.out") (Join-Path $Logs "defenseclaw.log") ""
  } finally {
    Remove-Item Env:DEFENSECLAW_GATEWAY_TOKEN -ErrorAction SilentlyContinue
    foreach ($k in $saved.Keys) {
      if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } else { Set-Item "Env:$k" $saved[$k] }
    }
  }
  Set-Content -Path (Join-Path $Run "defenseclaw.pid") -Value $p.Id
  Wait-Until { try { Invoke-RestMethod -TimeoutSec 2 "http://127.0.0.1:$DcPort/health" | Out-Null; $true } catch { $false } } 30 $p.Id "DefenseClaw" (Join-Path $Logs "defenseclaw.log")
  Say "DefenseClaw on 127.0.0.1:$DcPort (pid $($p.Id))"
}

function Start-Helper([string]$state) {
  if (PidOf "helper") { return }
  $vr = New-VmRoot
  $log = Join-Path $Logs "helper.log"
  $hargs = @("-pipe", $Pipe, "-gateway-pipe", $HelperGwPipe, "-dir", $Vmm, "-vms", $vr, "-roots", $state, "-exports", (Join-Path $GasHome "exports"), "-sync", "inplace",
    "-broker", $BrokerHelperPipe, "-relay", "$BrokerPipe=$BrokerPrivate", "-relay", "$ApproverPipe=$ApproverPrivate")
  # Each VM mounts the harness drive, and the guest's 127.0.0.1:13400 reaches
  # the gateway's pipe through the helper.
  if ($InVm) { $hargs += @("-harness", $Harness, "-harness-pipe", $GwPipe) }
  $p = Start-Daemon (Join-Path $Vmm "ovmm-helper.exe") $hargs (Join-Path $Logs "helper.out") $log ""
  Set-Content -Path (Join-Path $Run "helper.pid") -Value $p.Id
  Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "listening on" } 30 $p.Id "sandbox helper" $log
  Say "sandbox helper on $Pipe (pid $($p.Id))"
}

# Linux runs the broker as its own user (platforms/halo/install_broker.sh),
# the ledger's only writer. Creating a user needs an administrator, so here it
# runs as the desk user and the gateway runs below it, at low integrity: the
# gateway cannot write the ledger, and reaches only the broker's gateway pipe,
# through the helper's relay. Its helper and approver pipes stay medium.
function Start-Broker([string]$data) {
  if (PidOf "broker") { return }
  $n = Get-NodeExe
  $saved = @{}
  $benv = @{ BROKER_AUDIT_DB = (Join-Path $data "audit.db"); BROKER_GATEWAY_SOCKET = $BrokerPrivate; BROKER_HELPER_SOCKET = $BrokerHelperPipe
    BROKER_APPROVER_SOCKET = $BrokerApproverPipe; BROKER_PROXY_SOCKET = $BrokerProxyPipe }
  foreach ($k in $benv.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); Set-Item "Env:$k" $benv[$k] }
  $log = Join-Path $Logs "broker.log"
  try {
    $p = Start-Daemon $n @("broker\brokerd.mjs") (Join-Path $Logs "broker.out") $log $Stack
  } finally {
    foreach ($k in $saved.Keys) {
      if ($null -eq $saved[$k]) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue } else { Set-Item "Env:$k" $saved[$k] }
    }
  }
  Set-Content -Path (Join-Path $Run "broker.pid") -Value $p.Id
  Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "broker listening" } 60 $p.Id "broker" $log
  Say "broker (pid $($p.Id)), the ledger's only writer: $(Join-Path $data 'audit.db')"
}

# Linux runs the approver as its own user so the gateway cannot approve its
# own turns; creating that user needs an administrator, so here it runs as
# the desk user, above the low-integrity gateway: the gateway reaches its
# gateway pipe only (through the helper's relay), not its admin pipe, and a
# turn is approved only once the approver has recorded it with the broker.
# Commands in the VM cannot reach its pipes.
function Start-Approver {
  if (PidOf "approver") { return }
  $n = Get-NodeExe
  $dir = Join-Path $GasHome "approver"
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $env:APPROVER_GATEWAY_SOCKET = $ApproverPrivate
  $env:APPROVER_ADMIN_SOCKET = $AdminPipe
  $env:APPROVER_BROKER_SOCKET = $BrokerApproverPipe
  $env:APPROVER_LOG = Join-Path $dir "decisions.jsonl"
  if (-not $env:APPROVER_TIMEOUT_S) { $env:APPROVER_TIMEOUT_S = "600" }
  $log = Join-Path $Logs "approver.log"
  $p = Start-Daemon $n @("approver\approverd.mjs") (Join-Path $Logs "approver.out") $log $Stack
  Set-Content -Path (Join-Path $Run "approver.pid") -Value $p.Id
  Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "approver listening" } 30 $p.Id "approver" $log
  Remove-Item Env:APPROVER_ADMIN_SOCKET, Env:APPROVER_LOG, Env:APPROVER_BROKER_SOCKET -ErrorAction SilentlyContinue
  $env:APPROVER_GATEWAY_SOCKET = $ApproverPipe
  Say "approver on $AdminPipe (pid $($p.Id)); held turns: gas.ps1 approve list"
}

function Set-GatewayEnv([string]$data, [string]$session) {
  Get-ChildItem Env: | Where-Object { $_.Name -like "ANTHROPIC_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
  # The system layout (protected service accounts) is Linux only.
  $env:GAS_LAYOUT = "user"
  $env:GATEWAY_PORT = "$Port"
  $env:GATEWAY_BIND = "127.0.0.1"
  $env:AXIS_POLICY_DIR = Join-Path $Stack "platforms\halo"
  $env:AXIS_POLICY = Join-Path $Stack "platforms\halo\axis-policy-readonly.yaml"
  # As install_service_accounts.sh --catalog: the developer desk's by default,
  # deskside (every change held) for unattended jobs.
  $env:AXIS_CATALOG = Join-Path $Stack "catalog\$(if ($Catalog -eq 'production') { 'deskside' } else { 'interactive' }).catalog.json"
  # The broker writes the ledger, $data\audit.db, and the gateway never opens
  # it: its AUDIT_DB only places its own files (fallback, debug log, plans)
  # in a directory it can write at low integrity.
  $env:GAS_BROKER_SOCKET = $BrokerPipe
  $env:AUDIT_DB = Join-Path $data "gateway\audit.db"
  $env:AXIS_STATE_ROOT = Get-StateRoot $data
  $env:AXIS_SESSION = $session
  # Resume is explicit, as on Linux (gas claude --new-work | --resume): for
  # this start only, never standing configuration.
  Remove-Item Env:AXIS_NEW_WORK, Env:AXIS_LEASE_ID -ErrorAction SilentlyContinue
  if ($NewWork -and $Resume) { Fail "-NewWork and -Resume <root> exclude each other" }
  if ($NewWork) { $env:AXIS_NEW_WORK = "1" }
  if ($Resume) {
    if ($Resume -notmatch '^[A-Za-z0-9_:-][A-Za-z0-9._:-]{0,127}$') { Fail "-Resume $Resume is not a lease id" }
    $env:AXIS_LEASE_ID = $Resume
  }
  $env:AXIS_USER = $env:USERNAME
  $env:AXIS_TENANT = "client-deskside"
  $env:LEMON_UPSTREAM = $Lemonade
  # Node drops an upstream silent for 300 s; Qwen3 on a laptop can think longer.
  if (-not $env:UPSTREAM_TIMEOUT_MS) { $env:UPSTREAM_TIMEOUT_MS = "1200000" }
  $env:LEMON_CLASSIFY = "on"
  if (-not $env:LEMON_CLASSIFY_MODE) { $env:LEMON_CLASSIFY_MODE = "keyword" }
  $env:SANDBOX_SOCKET = $HelperGwPipe
  $env:SANDBOX_PROFILE = "high_assurance"
  Remove-Item Env:GATEWAY_CHANNEL, Env:GATEWAY_PIPE, Env:HARNESS_TTY, Env:HARNESS_WAIT -ErrorAction SilentlyContinue
  if ($InVm) {
    # The gateway starts Claude Code in the session VM, as the harness user,
    # on a terminal; its 127.0.0.1:13400 there reaches the gateway's pipe
    # through the helper, and the gateway listens on no port.
    $env:HARNESS_IN_VM = "1"
    $env:GATEWAY_PIPE = $GwPipe
    $env:HARNESS_TTY = "1"
  } else {
    # Claude Code on the host reaches the gateway over loopback TCP.
    $env:HARNESS_IN_VM = "0"
    $env:GATEWAY_CHANNEL = "0"
  }
  # A person types to Claude Code's own interface: a call to a tool its launch
  # did not offer stops the session, as for the interactive harness on Linux.
  if (-not $env:GAS_UNGOVERNED_TOOLS) { $env:GAS_UNGOVERNED_TOOLS = "refuse" }
  # Only the holder of the session's token moves its turns
  # (gateway/model_auth.js): the host's port is open to every process on the
  # machine, and in the VM the token is Claude Code's key. Never off here.
  if ($env:GATEWAY_MODEL_AUTH -and $env:GATEWAY_MODEL_AUTH -ne "token") {
    Fail "GATEWAY_MODEL_AUTH=${env:GATEWAY_MODEL_AUTH}: on Windows model calls always need the session's token; unset it"
  }
  $env:GATEWAY_MODEL_AUTH = "token"
  $env:APPROVER_GATEWAY_SOCKET = $ApproverPipe
  if ($NoDefenseClaw) {
    $env:GAS_POLICY_ENGINES = "amd"; $env:DEFENSECLAW_CONSULT = "off"; $env:GAS_INGRESS = "off"
  } else {
    $env:GAS_POLICY_ENGINES = "defenseclaw,amd"
    $env:DEFENSECLAW_URL = "http://127.0.0.1:$DcPort"
    $env:DEFENSECLAW_TOKEN_FILE = Join-Path $Dc "home\token"
    $env:DEFENSECLAW_CONSULT = "enforce"; $env:DEFENSECLAW_CONSULT_FAIL = "closed"; $env:GAS_INGRESS = "on"
  }
  $b = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  $env:GATEWAY_MCP_TOKEN = ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

# What Claude Code is offered, as scripts/tool_gating.env.sh computes it for a
# Linux launch (GAS_HARNESS_TOOLS, GAS_FILE_TOOLS, GAS_DELEGATE, GAS_PLANNING),
# fixed at start: the gateway records it (GAS_HARNESS_LAUNCH). In the session
# VM it is HARNESS_ARGV, as axis_guest_claude_tty_argv builds it on Linux;
# on the host every claude takes it from run\claude.json.
function Set-ClaudeLaunch([string]$node) {
  if ("$env:GAS_PROJECT_MEMORY" -notin @("", "off")) { Fail "GAS_PROJECT_MEMORY is not on Windows yet; unset it" }
  if ("$env:GAS_REGISTRY_HOP" -eq "on") { Fail "GAS_REGISTRY_HOP is not on Windows yet; unset it" }
  # The gateway runs a subagent's harness itself, and the default one (scripts\subagent_claude.sh) is bash.
  if ("$env:GAS_DELEGATE".Trim() -eq "on" -and -not "$env:GAS_DELEGATE_HARNESS".Trim()) {
    Fail "GAS_DELEGATE=on needs GAS_DELEGATE_HARNESS on Windows (a .js or .mjs, or an .exe): the default subagent harness is a bash script"
  }
  # As platforms\halo\service_env.sh refuses it: the gateway serves the permission tool only with planning on.
  if ("$env:GAS_HARNESS_TOOLS".Trim() -eq "planning" -and "$env:GAS_PLANNING".Trim() -ne "on" -and "$env:GAS_PLAN_FIRST".Trim() -ne "on") {
    Fail "GAS_HARNESS_TOOLS=planning needs GAS_PLANNING=on or GAS_PLAN_FIRST=on: without either the gateway does not serve the permission tool Claude Code asks"
  }
  $bash = Get-GitBash; if (-not $bash) { Fail "Git for Windows is not installed (Claude Code needs its bash)" }
  # Git for Windows checks scripts out with CRLF, which bash does not take.
  $gate = (Get-Content (Join-Path $Stack "scripts\tool_gating.env.sh") -Raw) -replace "`r", ""
  $print = @'
axis_harness_tools || exit 2
axis_harness_prompt || exit 2
axis_wrap_required_gate || exit 3
printf '%s\n' "allowed=$AXIS_ALLOWED_TOOLS" "disallowed=$AXIS_DISALLOWED_TOOLS" "tools=$AXIS_HARNESS_TOOLS" \
  "permission_prompt=${AXIS_PERMISSION_PROMPT[*]:-}" "prompt=$AXIS_HARNESS_PROMPT"
if axis_planning_on; then echo planning=on; else echo planning=off; fi
if axis_skills_on; then echo skills=on; else echo skills=off; fi
for a in "${AXIS_PERMISSION_PROMPT[@]}"; do printf 'pp=%s\n' "$a"; done
for a in "${AXIS_CLAUDE_ENV[@]}" "${AXIS_HARNESS_ENV[@]}"; do printf 'env=%s\n' "$a"; done
'@
  $sh = Join-Path $Run "tool_gating.sh"
  [IO.File]::WriteAllText($sh, "$gate`n$($print -replace "`r", '')`n", [Text.UTF8Encoding]::new($false))
  $lines = & $bash --noprofile --norc $sh
  # As on Linux: nothing wraps Claude Code in AXIS here.
  if ($LASTEXITCODE -eq 3) { Fail "AXIS_WRAP_REQUIRED is set, and gas.ps1 does not wrap Claude Code in AXIS: unset it" }
  if ($LASTEXITCODE -ne 0) { Fail "scripts\tool_gating.env.sh refused the launch settings (GAS_HARNESS_TOOLS, GAS_HARNESS_PROMPT)" }
  $g = @{}; $pp = @(); $genv = @()
  foreach ($l in $lines) {
    $k, $v = "$l" -split "=", 2
    if ($k -eq "pp") { $pp += $v } elseif ($k -eq "env") { $genv += $v } else { $g[$k] = $v }
  }
  if (-not $g.allowed -or -not $g.disallowed -or -not $g.planning -or -not $g.prompt -or -not $g.skills) { Fail "could not read the launch settings from scripts\tool_gating.env.sh" }
  # GAS's skills reach the session VM on a drive of their own, which the Windows helper does not attach yet.
  if ($g.skills -eq "on") { Fail "GAS_SKILLS is not on Windows yet; unset GAS_SKILLS and GAS_SKILLS_DIR" }
  $rec = Join-Path $Run "harness-launch.json"
  $out = Join-Path $Run "launch"
  Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
  $plan = @("scripts\harness_launch.mjs", "plan", "--workdir", (Join-Path $GasHome "cwd"), "--record", $rec, "--out", $out)
  if ($InVm) {
    # GAS's prompt names the directory Claude Code runs in, the guest's.
    $plan += @("--prompt-cwd", "/home/harness")
    $v = Get-HarnessVersion
  } else {
    $c = Get-Claude
    $v = if ($c) { "$(& $c --version 2>$null)".Trim() } else { "" }
  }
  if ($v) { $plan += @("--harness", "claude-code", "--harness-version", $v) }
  Push-Location $Stack
  try { & $node @plan | Out-Null } finally { Pop-Location }
  if ($LASTEXITCODE -ne 0) { Fail "scripts\harness_launch.mjs could not plan what the launch opens" }
  $env:GAS_HARNESS_LAUNCH = (Get-Content $rec -Raw).Trim()
  if (-not $InVm) {
    # The environment every launch sets (AXIS_CLAUDE_ENV, AXIS_HARNESS_ENV) is a
    # JSON array even when it has one entry.
    [ordered]@{ allowed = $g.allowed; disallowed = $g.disallowed; tools = $g.tools; permission_prompt = $g.permission_prompt; planning = $g.planning; prompt = $g.prompt; env = @($genv) } |
      ConvertTo-Json | Set-Content -Path (Join-Path $Run "claude.json") -Encoding ascii
    return
  }
  # guest_argv.js builds the isolation flags, as for a host launch.
  $launch = [ordered]@{ tools = $g.tools; prompt = $g.prompt; cwd = "/home/harness"; promptFile = (Join-Path $out "system-prompt.md") }
  $m = Get-Model
  if (-not $m) { Fail "no model: start Lemonade with a model, or pass -Model (Claude Code in the session VM takes it at start)" }
  $timeout = if ($g.planning -ne "on") { "" } elseif ($env:MCP_TOOL_TIMEOUT) { $env:MCP_TOOL_TIMEOUT } else { "660000" }
  $in = Join-Path $Run "harness-argv.in.json"; $argvOut = Join-Path $Run "harness-argv.json"
  $inputs = [ordered]@{ allowed = $g.allowed; disallowed = $g.disallowed; launch = $launch; permissionPrompt = $pp; env = $genv
    model = $m; timeout = $timeout; permissionMode = "$env:HARNESS_PERMISSION_MODE" }
  [IO.File]::WriteAllText($in, (ConvertTo-Json -InputObject $inputs -Depth 3), [Text.UTF8Encoding]::new($false))
  & $node (Join-Path $Here "guest_argv.js") $in $argvOut
  if ($LASTEXITCODE -ne 0) { Fail "platforms\windows\guest_argv.js could not build Claude Code's launch in the session VM" }
  $env:HARNESS_ARGV = [IO.File]::ReadAllText($argvOut)
  $script:HarnessModel = $m
}

# The gateway's model routing, for session.json: `status` and the end-to-end
# suite (tests/developer_journeys) read it back. Names only these; never a key.
function Get-Routing {
  $r = [ordered]@{}
  foreach ($k in "LEMON_ROUTER", "LEMON_FORCE_FRONTIER", "FRONTIER_UPSTREAM", "FRONTIER_MODEL") { $r[$k] = "$([Environment]::GetEnvironmentVariable($k))" }
  return $r
}

function Start-Gas([string]$data, [string]$session) {
  $ErrorActionPreference = "Continue"
  Assert-InstalledMatchesClone
  if (-not (Get-Whp)) { Fail "the Windows Hypervisor Platform is off; see gas.ps1 check" }
  $n = Get-NodeExe; if (-not $n) { Fail "Node 22.15 or later is not on PATH" }
  if (PidOf "gateway") { Say "already running (gas.ps1 stop first)"; return }
  if ($InVm) {
    if (-not (Get-HarnessVersion)) { Fail "no harness drive built for this release: run gas.ps1 install" }
  } elseif (Test-Port $Port) { Fail "port $Port is in use by another program; set GATEWAY_PORT" }
  New-Item -ItemType Directory -Force -Path $Run, $Logs, $data, (Join-Path $GasHome "cwd") | Out-Null
  Move-GatewayFiles $data
  Set-GatewayEnv $data $session
  Set-ClaudeLaunch $n
  Push-Location $Stack
  try {
    & $n scripts\start_gate.mjs
    if ($LASTEXITCODE -ne 0) { Fail "policies or catalog do not match their pins; not starting" }
  } finally { Pop-Location }
  # Taken before the gateway loads the catalog, so a later change to the file
  # never matches it (session.json; the e2e toolkit's check refuses then).
  $catalogSha = (Get-FileHash -Algorithm SHA256 $env:AXIS_CATALOG).Hash.ToLower()
  $script:StopOnFail = $true
  if (-not $NoDefenseClaw) { Start-DefenseClaw }
  Start-Broker $data
  Start-Approver
  Start-Helper (Get-StateRoot $data)
  # What the low-integrity gateway may write: its own files, the state root
  # (lease directories, shared with the helper) and what it keeps beside it,
  # and its temporary files.
  $gw = Join-Path $data "gateway"
  Set-LowLabel $gw
  New-Item -ItemType Directory -Force -Path (Join-Path $gw "tmp") | Out-Null
  $tmp = @($env:TEMP, $env:TMP)
  $env:TEMP = $env:TMP = Join-Path $gw "tmp"
  $log = Join-Path $Logs "gateway.log"
  try {
    $p = Start-Daemon $n @("gateway\unified_server.js") (Join-Path $Logs "gateway.out") $log $Stack -Low
  } finally { $env:TEMP, $env:TMP = $tmp }
  Set-Content -Path (Join-Path $Run "gateway.pid") -Value $p.Id
  $ledger = Join-Path $data "audit.db"
  if ($InVm) {
    # The gateway boots the session VM before it says Claude Code is up there,
    # once the session is bound to its work. While the ledger holds work to
    # resume, a start that names none binds none, and boots nothing.
    Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "terminal in sbx-|guest harness start requested" } 300 $p.Id "Claude Code in the session VM" $log
    if ((Get-Content $log -Raw) -notmatch "terminal in sbx-") {
      $offer = Get-ResumeOffer $ledger $session
      if ($offer) {
        $script:StopOnFail = $false
        Stop-Gas
        Say "the ledger holds work you can resume (the last active first):"
        $offer | ForEach-Object { Say "  $_" }
        Fail "start again with -Resume <root> to go on with one, or -NewWork"
      }
      Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "terminal in sbx-" } 300 $p.Id "Claude Code in the session VM" $log
    }
    $rec = @{ data = $data; session = $session; model = $script:HarnessModel; upstream = $Lemonade; harness = "vm"; catalog = $env:AXIS_CATALOG; catalog_sha256 = $catalogSha; routing = (Get-Routing) } | ConvertTo-Json
    [IO.File]::WriteAllText((Join-Path $Run "session.json"), $rec, [Text.UTF8Encoding]::new($false))
    Say "gateway on $GwPipe (pid $($p.Id), low integrity), session $session, catalog $Catalog, ledger $ledger"
    Say "Claude Code $(Get-HarnessVersion) runs in the session VM: gas.ps1 claude attaches to it"
    $script:StopOnFail = $false
    return
  }
  Wait-Until { Test-Port $Port } 60 $p.Id "gateway" $log
  $mcp = @{ mcpServers = @{ axis = @{ type = "http"; url = "http://127.0.0.1:$Port/mcp"; headers = @{ Authorization = "Bearer $env:GATEWAY_MCP_TOKEN" } } } } | ConvertTo-Json -Depth 5
  Set-Content -Path (Join-Path $Run "mcp.json") -Value $mcp -Encoding ascii
  $rec = @{ data = $data; session = $session; model = (Get-Model); upstream = $Lemonade; harness = "host"; catalog = $env:AXIS_CATALOG; catalog_sha256 = $catalogSha; routing = (Get-Routing) } | ConvertTo-Json
  [IO.File]::WriteAllText((Join-Path $Run "session.json"), $rec, [Text.UTF8Encoding]::new($false))
  Say "gateway on 127.0.0.1:$Port (pid $($p.Id), low integrity), session $session, catalog $Catalog, ledger $ledger"
  $script:StopOnFail = $false
}

# What the running session was started with: Claude Code in the session VM
# ("vm") or on the host ("host").
function Get-Session {
  if (-not (PidOf "gateway")) { Fail "the gateway is not running: gas.ps1 start" }
  $f = Join-Path $Run "session.json"
  if (-not (Test-Path $f)) { Fail "the gateway was started by an older gas.ps1: gas.ps1 stop, then start" }
  $s = [IO.File]::ReadAllText($f) | ConvertFrom-Json
  if (-not $s.harness) { $s | Add-Member harness "host" }
  return $s
}

# Types tasks into Claude Code in the session VM and waits for each
# (terminal_task.mjs); with -RequireToolcall each must make a run call.
function Invoke-VmTasks([string[]]$tasks, [string]$db, [string]$log, [switch]$RequireToolcall) {
  $ErrorActionPreference = "Continue"
  $f = Join-Path $Run "tasks.json"
  [IO.File]::WriteAllText($f, (ConvertTo-Json -InputObject @($tasks)), [Text.UTF8Encoding]::new($false))
  $a = @((Join-Path $Here "terminal_task.mjs"), "--socket", $Pipe, "--db", $db, "--tasks", $f)
  if ($log) { $a += @("--log", $log) }
  if ($RequireToolcall) { $a += "--require-toolcall" }
  Push-Location $Stack
  try { & (Get-NodeExe) @a | Out-Host; return $LASTEXITCODE } finally { Pop-Location }
}

function Stop-Gas {
  $ErrorActionPreference = "Continue"
  $g = PidOf "gateway"
  if ($g) {
    # A console Ctrl+C lets the gateway sync every lease back and destroy its VM.
    & (Join-Path $Vmm "console-interrupt.exe") $g | Out-Null
    for ($i = 0; $i -lt 300 -and (Get-Process -Id $g -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    if (Get-Process -Id $g -ErrorAction SilentlyContinue) { Stop-Process -Id $g -Force; Say "gateway did not stop in 30 s; killed" } else { Say "gateway stopped" }
    Remove-Item (Join-Path $Run "gateway.pid") -Force -ErrorAction SilentlyContinue
  }
  foreach ($name in "helper", "approver", "defenseclaw") {
    $p = PidOf $name
    if ($p) { Stop-Process -Id $p -Force; Remove-Item (Join-Path $Run "$name.pid") -Force; Say "$name stopped" }
  }
  # Last, once nothing writes to it any more; Ctrl+C lets it close the ledger.
  $b = PidOf "broker"
  if ($b) {
    & (Join-Path $Vmm "console-interrupt.exe") $b | Out-Null
    for ($i = 0; $i -lt 100 -and (Get-Process -Id $b -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    if (Get-Process -Id $b -ErrorAction SilentlyContinue) { Stop-Process -Id $b -Force; Say "broker did not stop in 10 s; killed" } else { Say "broker stopped" }
    Remove-Item (Join-Path $Run "broker.pid") -Force -ErrorAction SilentlyContinue
  }
}

# --- Claude Code -------------------------------------------------------------

function Set-ClaudeEnv {
  $s = Get-Session
  $c = Get-Claude
  if ((Get-ClaudeVersion $c) -ne $ClaudeVersion) { Fail "Claude Code $ClaudeVersion is not installed on the host: run gas.ps1 install with HARNESS_IN_VM=0" }
  $m = if ($Model) { $Model } else { $s.model }
  if (-not $m) { Fail "no model: start Lemonade with a model, or pass -Model" }
  Get-ChildItem Env: | Where-Object { $_.Name -like "ANTHROPIC_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
  $env:CLAUDE_CONFIG_DIR = Join-Path $GasHome "claude"
  $env:CLAUDE_CODE_GIT_BASH_PATH = Get-GitBash
  $env:ANTHROPIC_BASE_URL = "http://127.0.0.1:$Port"
  foreach ($k in "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL") { Set-Item "Env:$k" $m }
  $env:API_TIMEOUT_MS = "1200000"
  $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
  $env:CLAUDE_CODE_ATTRIBUTION_HEADER = "0"
  $env:DISABLE_AUTOUPDATER = "1"
  # As tool_gating.env.sh: the gateway serves no tool search, and a release
  # that defers tools until one would hide run from the model.
  $env:ENABLE_TOOL_SEARCH = "false"
  # In -p mode Claude Code otherwise starts before the gateway's tools are listed.
  $env:MCP_CONNECTION_NONBLOCKING = "false"
  $cwd = Join-Path $GasHome "cwd"
  New-Item -ItemType Directory -Force -Path $env:CLAUDE_CONFIG_DIR, $cwd | Out-Null
  # The first-run theme and welcome, as shared/harness_config.js seeds them;
  # folder trust stays with the person. Claude Code's file is never replaced,
  # and it takes no byte order mark, which Set-Content would write.
  $seed = Join-Path $env:CLAUDE_CONFIG_DIR ".claude.json"; $f = $null
  try { $f = [IO.File]::Open($seed, [IO.FileMode]::CreateNew) } catch [IO.IOException] { if (-not (Test-Path $seed)) { throw } }
  if ($f) {
    try {
      $b = [Text.UTF8Encoding]::new($false).GetBytes("{`n  `"hasCompletedOnboarding`": true,`n  `"theme`": `"dark`"`n}`n")
      $f.Write($b, 0, $b.Length); $f.Dispose()
    } catch { $f.Dispose(); Remove-Item -LiteralPath $seed -ErrorAction SilentlyContinue; throw }
  }
  $f = Join-Path $Run "claude.json"
  if (-not (Test-Path $f)) { Fail "the gateway was started by an older gas.ps1: gas.ps1 stop, then start" }
  $l = Get-Content $f -Raw | ConvertFrom-Json
  if ($null -eq $l.env) { Fail "the gateway was started by an older gas.ps1: gas.ps1 stop, then start" }
  # What tool_gating.env.sh sets for every launch, as in the session VM.
  foreach ($kv in @($l.env)) {
    $k, $v = "$kv" -split "=", 2
    Set-Item "Env:$k" $v
  }
  # guest_argv.js builds the isolation flags, as for the session VM.
  $in = Join-Path $Run "isolation.in.json"; $isoOut = Join-Path $Run "isolation.json"
  $launch = [ordered]@{ tools = "$($l.tools)"; prompt = $l.prompt; cwd = $cwd; promptFile = (Join-Path $Run "launch\system-prompt.md") }
  [IO.File]::WriteAllText($in, (ConvertTo-Json -InputObject $launch), [Text.UTF8Encoding]::new($false))
  & (Get-NodeExe) (Join-Path $Here "guest_argv.js") --isolation $in $isoOut
  if ($LASTEXITCODE -ne 0) { Fail "platforms\windows\guest_argv.js could not build Claude Code's isolation: gas.ps1 stop, then start" }
  # Windows PowerShell's ConvertFrom-Json does not unroll an array.
  $flags = [IO.File]::ReadAllText($isoOut) | ConvertFrom-Json
  $flags = @($flags)
  $bare = $flags.Count -eq 1 -and $flags[0] -eq "--bare"
  # Windows PowerShell drops an empty argument, hence --tools= and
  # --setting-sources=, and passes a double quote or a final backslash in
  # one mangled.
  $iso = @()
  for ($i = 0; $i -lt $flags.Count; $i++) {
    if ($i + 1 -lt $flags.Count -and $flags[$i] -in @("--setting-sources", "--tools")) { $iso += "$($flags[$i])=$($flags[$i + 1])"; $i++; continue }
    if ($flags[$i].Contains('"') -or $flags[$i].EndsWith("\")) { Fail "Claude Code's launch has an argument with a double quote or a final backslash, which Windows PowerShell cannot pass" }
    $iso += $flags[$i]
  }
  # The session's token, which the gateway's model calls need; --bare takes
  # only ANTHROPIC_API_KEY.
  $tok = ((Get-Content (Join-Path $Run "mcp.json") -Raw | ConvertFrom-Json).mcpServers.axis.headers.Authorization) -replace '^Bearer ', ''
  if ($bare) { $env:ANTHROPIC_API_KEY = $tok } else { $env:ANTHROPIC_AUTH_TOKEN = $tok }
  # Planning's tools wait for a person at the approver.
  if ($l.planning -eq "on" -and -not $env:MCP_TOOL_TIMEOUT) { $env:MCP_TOOL_TIMEOUT = "660000" }
  $script:ClaudeExe = $c
  $script:ClaudeCwd = $cwd
  if ($iso -notcontains "--strict-mcp-config") { $iso += "--strict-mcp-config" }
  $script:ClaudeArgs = @("--model", $m, "--mcp-config", (Join-Path $Run "mcp.json")) + $iso +
    @("--allowedTools", $l.allowed, "--disallowedTools", $l.disallowed)
  # One task: planning's front end takes Claude Code's permission prompts to the approver.
  $script:ClaudeTaskArgs = @(-split "$($l.permission_prompt)" | Where-Object { $_ }) + @("--permission-mode", "acceptEdits")
}

function Invoke-Claude([string]$text, [string]$out) {
  $ErrorActionPreference = "Continue"
  Set-ClaudeEnv
  Push-Location $script:ClaudeCwd
  try {
    & $script:ClaudeExe -p $text @script:ClaudeArgs @script:ClaudeTaskArgs --output-format stream-json --verbose > $out 2> "$out.err"
    return $LASTEXITCODE
  } finally { Pop-Location }
}

function Show-Result([string]$jsonl) {
  $last = Get-Content $jsonl | Where-Object { $_ -match '"type":"result"' } | Select-Object -Last 1
  if ($last) { ($last | ConvertFrom-Json).result } else { "(no result; see $jsonl.err)" }
}

function Show-Status {
  foreach ($name in "defenseclaw", "broker", "approver", "helper", "gateway") {
    $p = PidOf $name
    Say ("{0,-12} {1}" -f $name, $(if ($p) { "running (pid $p)" } else { "stopped" }))
  }
  $sf = Join-Path $Run "session.json"
  if ((PidOf "gateway") -and (Test-Path $sf)) {
    $s = [IO.File]::ReadAllText($sf) | ConvertFrom-Json
    Say "session $($s.session), model $($s.model) at $($s.upstream), Claude Code $(if ($s.harness -eq 'vm') { 'in the session VM (gas.ps1 claude attaches)' } else { 'on the host' })"
    Say "ledger $(Join-Path $s.data 'audit.db'); lease directories (synced back at session end) under $(Get-StateRoot $s.data)"
    if ($s.catalog) { Say "catalog $($s.catalog)" }
  }
}

# DefenseClaw leaves files whose DACL denies the owner WRITE_DAC, which
# Remove-Item -Force cannot delete; File.Delete only needs the parent's rights.
function Remove-Tree([string]$dir) {
  if (-not (Test-Path $dir)) { return }
  Get-ChildItem -LiteralPath $dir -Recurse -Force -File | ForEach-Object {
    if ($_.IsReadOnly) { $_.IsReadOnly = $false }
    [IO.File]::Delete($_.FullName)
  }
  Remove-Item -LiteralPath $dir -Recurse -Force
}

# --- main --------------------------------------------------------------------

New-Item -ItemType Directory -Force -Path $GasHome, $Run, $Logs | Out-Null
if (($Command -in @("install", "start", "claude", "e2e")) -and (Test-Elevated)) { Fail $ElevatedMsg }
switch ($Command) {
  "check" { if (Show-Check) { exit 0 } else { exit 1 } }
  "install" {
    if (-not (Show-Check)) { Fail "fix the items above, then run gas.ps1 install again" }
    Install-Npm
    if (-not $InVm) { Install-Claude }
    Install-Vmm
    Install-Harness
    if (-not $NoDefenseClaw) { Install-DefenseClaw }
    Say "installed. Next: gas.ps1 start, then gas.ps1 claude"
  }
  "start" {
    $session = "win-" + (Get-Date -Format "yyyyMMdd-HHmmss")
    Start-Gas $Data $session
  }
  "stop" { Stop-Gas }
  "uninstall" {
    Stop-Gas
    $vr = Get-VmRoot
    if ($vr -notlike "$GasHome*") { Remove-Tree $vr }
    Remove-Tree $GasHome
    Say "removed $GasHome"
  }
  "approve" {
    $ErrorActionPreference = "Continue"
    if (-not (PidOf "approver")) { Fail "the approver is not running: gas.ps1 start" }
    $env:APPROVER_ADMIN_SOCKET = $AdminPipe
    $a = @($Rest | Where-Object { $_ })
    if ($a.Count -eq 0) { $a = @("list") }
    & (Get-NodeExe) (Join-Path $Stack "approver\gas-approve.mjs") @a
    exit $LASTEXITCODE
  }
  "status" { Show-Status }
  "claude" {
    $ErrorActionPreference = "Continue"
    $s = Get-Session
    if ($s.harness -eq "vm") {
      if ($Model -and $Model -ne $s.model) { Fail "Claude Code in the session VM took its model ($($s.model)) at start: gas.ps1 stop, then start -Model $Model" }
      if ($Prompt) {
        $rc = Invoke-VmTasks @($Prompt) (Join-Path $s.data "audit.db") ""
        Say "Claude Code goes on in the session VM: gas.ps1 claude attaches to it"
        exit $rc
      }
      Push-Location $Stack
      try { & (Get-NodeExe) "scripts\gas_terminal.mjs" attach --socket $Pipe } finally { Pop-Location }
      exit $LASTEXITCODE
    }
    if ($Prompt) {
      $out = Join-Path $Logs ("claude-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".jsonl")
      $rc = Invoke-Claude $Prompt $out
      Show-Result $out
      Say "transcript $out"
      exit $rc
    }
    Set-ClaudeEnv
    Set-Location $script:ClaudeCwd
    & $script:ClaudeExe @script:ClaudeArgs
    exit $LASTEXITCODE
  }
  "e2e" {
    $ErrorActionPreference = "Continue"
    if (PidOf "gateway") { Fail "a gateway is running; gas.ps1 stop first" }
    $tag = Get-Date -Format "yyyyMMdd-HHmmss"
    $d = Join-Path $GasHome "e2e\$tag"
    # The deskside catalog, as halo_claude_session_microvm_e2e.sh: under the
    # interactive one the keyword classifier puts turn 1, which also tries a
    # write, in Development (ExecuteLocal), not Investigation (ReadOnly).
    $Catalog = "production"
    Start-Gas $d "e2e-$tag"
    $t1 = "Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."
    $t2 = "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."
    if ($InVm) {
      # Typed into Claude Code's own interface in the session VM, one turn each.
      Say "turns 1 (an investigation: ReadOnly) and 2 (a local build step: ExecuteLocal), typed into Claude Code in the session VM"
      $r = Invoke-VmTasks @($t1, $t2) (Join-Path $d "audit.db") (Join-Path $d "terminal.bin") -RequireToolcall
      Say "  terminal_task exit $r"
    } else {
      Say "turn 1 (an investigation: ReadOnly)"; $r1 = Invoke-Claude $t1 (Join-Path $d "turn1.jsonl"); Say "  claude exit $r1"
      Say "turn 2 (a local build step: ExecuteLocal)"; $r2 = Invoke-Claude $t2 (Join-Path $d "turn2.jsonl"); Say "  claude exit $r2"
    }
    $before = Get-ChildItem -Recurse -Filter results.txt (Get-StateRoot $d) -ErrorAction SilentlyContinue | Select-Object -First 1
    $n = Get-NodeExe
    $check = Join-Path $Here "isolation_check.mjs"
    $ledger = Join-Path $d "audit.db"
    # What the gateway, at low integrity, can reach; then receipts the broker did not mint.
    Say "isolation: a low-integrity process (as the gateway runs) and the helper's receipts"
    $lowOut = Join-Path $d "isolation-low.out"
    $deny = @($Pipe, $BrokerHelperPipe, $BrokerApproverPipe, $BrokerPrivate, $ApproverPrivate, $AdminPipe) -join ","
    $reach = @($HelperGwPipe, $BrokerPipe, $ApproverPipe) -join ","
    $lp = Start-Daemon $n @($check, "low", "--ledger", $ledger, "--deny", $deny, "--reach", $reach) $lowOut (Join-Path $d "isolation-low.err") $Stack -Low
    # Its answer counts only while everything it asks about still runs.
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-Process -Id $lp.Id -ErrorAction SilentlyContinue) -and $clock.Elapsed.TotalSeconds -lt 120) { Start-Sleep -Milliseconds 200 }
    $lowDone = -not (Get-Process -Id $lp.Id -ErrorAction SilentlyContinue)
    if (-not $lowDone) { Stop-Process -Id $lp.Id -Force -ErrorAction SilentlyContinue; Say "  FAIL the low-integrity check did not finish in 120 s" }
    $lowText = Get-Content $lowOut -Raw -ErrorAction SilentlyContinue
    $lowText -split "`r?`n" | Where-Object { $_ } | ForEach-Object { Say "  $_" }
    Say "  (low-integrity check: $([int]$clock.Elapsed.TotalSeconds) s)"
    $isoFail = [int](-not $lowDone -or -not $lowText -or $lowText -match "FAIL")
    Push-Location $Stack
    try { & $n $check receipts --helper $Pipe | ForEach-Object { Say "  $_" }; if ($LASTEXITCODE -ne 0) { $isoFail = 1 } } finally { Pop-Location }
    $g = PidOf "gateway"
    & (Join-Path $Vmm "console-interrupt.exe") $g | Out-Null
    for ($i = 0; $i -lt 300 -and (Get-Process -Id $g -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    Remove-Item (Join-Path $Run "gateway.pid") -Force -ErrorAction SilentlyContinue
    $client = "file:///" + ((Join-Path $Stack "isolation_sandbox\client\isolation_sandbox.js") -replace '\\', '/')
    $live = & $n -e "import(process.argv[1]).then(async m => { const b = await m.controlRequest(process.argv[2], {operation:'list'}); process.stdout.write(String(b.handles.length)); })" $client $Pipe
    Stop-Gas
    # The broker's ledger, not the gateway's AUDIT_DB.
    $env:AUDIT_DB = $ledger
    $env:PLANE = "unified"; $env:E2E_BACKENDS = "openvmm"
    $env:E2E_RESULTS_BEFORE_END = $(if ($before) { "present" } else { "" }); $env:E2E_LIVE_SANDBOXES = "$live"
    & $n (Join-Path $Stack "scripts\verify_claude_session_microvm.mjs")
    $rc = $LASTEXITCODE
    Push-Location $Stack
    try {
      & $n $check ledger --ledger $ledger --harness $(if ($InVm) { "1" } else { "0" }) | ForEach-Object { Say "  $_" }
      if ($LASTEXITCODE -ne 0) { $isoFail = 1 }
    } finally { Pop-Location }
    if ($rc -eq 0 -and $isoFail -ne 0) { Say "isolation checks FAILED"; $rc = 1 }
    Say "e2e $(if ($rc -eq 0) { 'PASSED' } else { 'FAILED' }); logs in $d"
    exit $rc
  }
}
