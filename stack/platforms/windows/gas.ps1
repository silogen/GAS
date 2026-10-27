# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
  GAS on native Windows: every agent command runs in a Linux microVM
  (OpenVMM on the Windows Hypervisor Platform) with AXIS enforcing inside it.

.DESCRIPTION
  gas.ps1 install   check the machine, install the npm deps, download and
                    verify the host tools, the guest image and DefenseClaw
  gas.ps1 start     start DefenseClaw, the sandbox helper and the gateway
  gas.ps1 claude    run Claude Code against the gateway (-Prompt for one task,
                    none for an interactive session)
  gas.ps1 status    what is running, and where the results are
  gas.ps1 stop      stop the gateway (syncs leases back), the helper, DefenseClaw
  gas.ps1 e2e       two Claude Code turns in a fresh session, then check the ledger
  gas.ps1 check     what install would do; installs nothing

  Everything goes to $env:GAS_HOME (default $env:USERPROFILE\.gas). No step
  needs administrator rights once the Windows Hypervisor Platform is on.
#>
param(
  [Parameter(Position = 0)][ValidateSet("install", "check", "start", "stop", "status", "claude", "e2e")][string]$Command = "status",
  [string]$Prompt = "",
  [string]$From = "",
  [string]$Model = "",
  [string]$Upstream = "",
  [switch]$NoDefenseClaw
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
$Data = if ($env:GAS_DATA) { $env:GAS_DATA } else { Join-Path $GasHome "data" }
$Port = if ($env:GATEWAY_PORT) { [int]$env:GATEWAY_PORT } else { 13400 }
$DcPort = if ($env:DEFENSECLAW_PORT) { [int]$env:DEFENSECLAW_PORT } else { 18970 }
$Pipe = "\\.\pipe\gas-sandbox-$env:USERNAME"
$Lemonade = if ($Upstream) { $Upstream } elseif ($env:LEMON_UPSTREAM) { $env:LEMON_UPSTREAM } else { "http://127.0.0.1:13305" }

function Say($m) { Write-Host "[gas] $m" }
function Fail($m) { Write-Host "[gas] $m" -ForegroundColor Red; exit 2 }

# --- checks ------------------------------------------------------------------

function Get-Whp {
  $f = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" -ErrorAction SilentlyContinue
  return ($f -and $f.InstallState -eq 1)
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
  $c = Get-Command claude -ErrorAction SilentlyContinue
  if ($c) { return $c.Source }
  $w = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_*\claude.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($w) { return $w.FullName }
  return $null
}

function Get-VmRoot {
  if ($env:GAS_VM_DIR) { return $env:GAS_VM_DIR }
  $d = Join-Path $GasHome "vm"
  # OpenVMM's vsock path is <vm dir>\<sandbox>\vsock plus a 45-byte suffix; AF_UNIX allows 107.
  if (($d.Length + 31 + 45) -le 107) { return $d }
  return Join-Path $env:SystemDrive ("gasvm-" + ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($env:USERNAME))) -replace "-", "").Substring(0, 8).ToLower())
}

function Get-Model {
  if ($Model) { return $Model }
  if ($env:GAS_MODEL) { return $env:GAS_MODEL }
  try { $h = Invoke-RestMethod -TimeoutSec 3 "$Lemonade/api/v1/health"; if ($h.model_loaded) { return $h.model_loaded } } catch {}
  return ""
}

function Show-Check {
  $ok = $true
  $os = [Environment]::OSVersion.Version
  $ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion").UBR
  Say "Windows $($os.Major).$($os.Minor).$($os.Build).$ubr (tested: 10.0.26100, Windows 11 24H2)"
  if (Get-Whp) { Say "Windows Hypervisor Platform: on" } else {
    $ok = $false
    Say "Windows Hypervisor Platform: OFF. An administrator runs this once, then reboots:"
    Say "  Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform"
  }
  $n = Get-NodeExe
  if ($n) { Say "Node: $(& $n --version) ($n)" } else { $ok = $false; Say "Node 22.15 or later: missing. winget install OpenJS.NodeJS.LTS" }
  $b = Get-GitBash
  if ($b) { Say "Git Bash: $b" } else { $ok = $false; Say "Git for Windows: missing (Claude Code needs its bash). winget install Git.Git" }
  $c = Get-Claude
  if ($c) { Say "Claude Code: $(& $c --version) ($c)" } else { $ok = $false; Say "Claude Code: missing. winget install Anthropic.ClaudeCode" }
  $m = Get-Model
  if ($m) { Say "Model: $m at $Lemonade" } else { Say "Model: none answering at $Lemonade (start Lemonade with a model, or pass -Upstream and -Model)" }
  $vr = Get-VmRoot
  Say "GAS home: $GasHome; VM dir: $vr"
  if (Test-Path (Join-Path $Vmm "installed.json")) { Say "installed: $((Get-Content (Join-Path $Vmm 'installed.json') -Raw | ConvertFrom-Json).tag)" } else { Say "installed: no" }
  return $ok
}

# --- install -----------------------------------------------------------------

function Get-Artifact($name, $sha) {
  New-Item -ItemType Directory -Force -Path $Dl | Out-Null
  $dst = Join-Path $Dl $name
  if ((Test-Path $dst) -and ((Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower() -eq $sha)) { return $dst }
  $base = if ($From) { $From } elseif ($env:GAS_RELEASE_URL) { $env:GAS_RELEASE_URL } else { $Artifacts.base_url }
  if (Test-Path $base -PathType Container) { Copy-Item (Join-Path $base $name) $dst -Force }
  else { Say "downloading $base/$name"; Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $dst }
  $got = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
  if ($got -ne $sha) { Remove-Item $dst -Force; Fail "$name sha256 $got, artifacts.json pins $sha" }
  return $dst
}

function Install-Vmm {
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
  @{ tag = $Artifacts.tag } | ConvertTo-Json | Set-Content -Path (Join-Path $Vmm "installed.json") -Encoding ascii
  Say "host tools and guest image $($Artifacts.tag): verified"
}

function Install-DefenseClaw {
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
  if (-not (Test-Path $bin)) {
    Remove-Item -Recurse -Force (Join-Path $Dc "bin") -ErrorAction SilentlyContinue
    Expand-Archive -Path $zip -DestinationPath (Join-Path $Dc "bin")
    $inner = Get-ChildItem -Recurse -Filter defenseclaw-gateway.exe (Join-Path $Dc "bin") | Select-Object -First 1
    if (-not $inner) { Fail "no defenseclaw-gateway.exe in the DefenseClaw zip" }
    if ($inner.DirectoryName -ne (Join-Path $Dc "bin")) { Get-ChildItem $inner.DirectoryName | Move-Item -Destination (Join-Path $Dc "bin") }
  }
  # The release carries no rule packs; they come from the same tag of the source repo.
  $src = Join-Path $Dc "src"
  if (-not (Test-Path (Join-Path $src "policies\guardrail\default"))) {
    Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue
    & git clone -q --filter=blob:none --no-checkout $v.git $src
    if ($LASTEXITCODE -ne 0) { Fail "could not clone $($v.git)" }
    & git -C $src sparse-checkout set policies
    & git -C $src checkout -q $v.commit
    if ($LASTEXITCODE -ne 0) { Fail "could not check out DefenseClaw $($v.commit)" }
  }
  $head = (& git -C $src rev-parse HEAD).Trim()
  if ($head -ne $v.commit) { Fail "DefenseClaw policies at $head, versions.json pins $($v.commit)" }
  Say "DefenseClaw $($v.version): verified"
}

function Install-Npm {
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

function Test-Port($p) {
  $c = New-Object System.Net.Sockets.TcpClient
  try { $c.Connect("127.0.0.1", $p); return $true } catch { return $false } finally { $c.Close() }
}

function Start-DefenseClaw {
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
    $p = Start-Process -FilePath $bin -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $Logs "defenseclaw.out") -RedirectStandardError (Join-Path $Logs "defenseclaw.log")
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
  $vr = Get-VmRoot
  if (-not (Test-Path $vr)) {
    New-Item -ItemType Directory -Force -Path $vr | Out-Null
    if ($vr -notlike "$GasHome*") { & icacls.exe $vr /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" | Out-Null }
  }
  $log = Join-Path $Logs "helper.log"
  $hargs = @("-pipe", $Pipe, "-dir", $Vmm, "-vms", $vr, "-roots", $state, "-exports", (Join-Path $GasHome "exports"), "-sync", "inplace")
  $p = Start-Process -FilePath (Join-Path $Vmm "ovmm-helper.exe") -ArgumentList $hargs -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $Logs "helper.out") -RedirectStandardError $log
  Set-Content -Path (Join-Path $Run "helper.pid") -Value $p.Id
  Wait-Until { (Get-Content $log -Raw -ErrorAction SilentlyContinue) -match "listening on" } 30 $p.Id "sandbox helper" $log
  Say "sandbox helper on $Pipe (pid $($p.Id))"
}

function Set-GatewayEnv([string]$data, [string]$session) {
  Get-ChildItem Env: | Where-Object { $_.Name -like "ANTHROPIC_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
  $env:GATEWAY_PORT = "$Port"
  $env:GATEWAY_BIND = "127.0.0.1"
  $env:AXIS_POLICY_DIR = Join-Path $Stack "platforms\halo"
  $env:AXIS_POLICY = Join-Path $Stack "platforms\halo\axis-policy-readonly.yaml"
  $env:AXIS_CATALOG = Join-Path $Stack "catalog\deskside.catalog.json"
  $env:AUDIT_DB = Join-Path $data "audit.db"
  $env:AXIS_STATE_ROOT = Join-Path $data "state"
  $env:AXIS_SESSION = $session
  $env:AXIS_USER = $env:USERNAME
  $env:AXIS_TENANT = "client-deskside"
  $env:LEMON_UPSTREAM = $Lemonade
  $env:LEMON_CLASSIFY = "on"
  if (-not $env:LEMON_CLASSIFY_MODE) { $env:LEMON_CLASSIFY_MODE = "keyword" }
  $env:SANDBOX_SOCKET = $Pipe
  $env:SANDBOX_PROFILE = "high_assurance"
  if ($NoDefenseClaw) {
    $env:GAS_POLICY_AUTHORITY = "amd"; $env:DEFENSECLAW_CONSULT = "off"; $env:GAS_INGRESS = "off"
  } else {
    $env:GAS_POLICY_AUTHORITY = "defenseclaw"
    $env:DEFENSECLAW_URL = "http://127.0.0.1:$DcPort"
    $env:DEFENSECLAW_TOKEN_FILE = Join-Path $Dc "home\token"
    $env:DEFENSECLAW_CONSULT = "enforce"; $env:DEFENSECLAW_CONSULT_FAIL = "closed"; $env:GAS_INGRESS = "on"
  }
  $b = New-Object byte[] 16; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  $env:GATEWAY_MCP_TOKEN = ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

function Start-Gas([string]$data, [string]$session) {
  if (-not (Test-Path (Join-Path $Vmm "installed.json"))) { Fail "not installed: run gas.ps1 install" }
  if (-not (Get-Whp)) { Fail "the Windows Hypervisor Platform is off; see gas.ps1 check" }
  $n = Get-NodeExe; if (-not $n) { Fail "Node 22.15 or later is not on PATH" }
  if (PidOf "gateway") { Say "already running (gas.ps1 stop first)"; return }
  if (Test-Port $Port) { Fail "port $Port is in use by another program; set GATEWAY_PORT" }
  New-Item -ItemType Directory -Force -Path $Run, $Logs, (Join-Path $data "state") | Out-Null
  Set-GatewayEnv $data $session
  Push-Location $Stack
  try {
    & $n scripts\start_gate.mjs
    if ($LASTEXITCODE -ne 0) { Fail "policies or catalog do not match their pins; not starting" }
  } finally { Pop-Location }
  if (-not $NoDefenseClaw) { Start-DefenseClaw }
  Start-Helper (Join-Path $data "state")
  $log = Join-Path $Logs "gateway.log"
  $p = Start-Process -FilePath $n -ArgumentList @("gateway\unified_server.js") -WorkingDirectory $Stack -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $Logs "gateway.out") -RedirectStandardError $log
  Set-Content -Path (Join-Path $Run "gateway.pid") -Value $p.Id
  Wait-Until { Test-Port $Port } 60 $p.Id "gateway" $log
  $mcp = @{ mcpServers = @{ axis = @{ type = "http"; url = "http://127.0.0.1:$Port/mcp"; headers = @{ Authorization = "Bearer $env:GATEWAY_MCP_TOKEN" } } } } | ConvertTo-Json -Depth 5
  Set-Content -Path (Join-Path $Run "mcp.json") -Value $mcp -Encoding ascii
  @{ data = $data; session = $session; model = (Get-Model); upstream = $Lemonade } | ConvertTo-Json | Set-Content -Path (Join-Path $Run "session.json") -Encoding ascii
  Say "gateway on 127.0.0.1:$Port (pid $($p.Id)), session $session, ledger $env:AUDIT_DB"
}

function Stop-Gas {
  $g = PidOf "gateway"
  if ($g) {
    # A console Ctrl+C lets the gateway sync every lease back and destroy its VM.
    & (Join-Path $Vmm "console-interrupt.exe") $g | Out-Null
    for ($i = 0; $i -lt 300 -and (Get-Process -Id $g -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    if (Get-Process -Id $g -ErrorAction SilentlyContinue) { Stop-Process -Id $g -Force; Say "gateway did not stop in 30 s; killed" } else { Say "gateway stopped" }
    Remove-Item (Join-Path $Run "gateway.pid") -Force -ErrorAction SilentlyContinue
  }
  foreach ($name in "helper", "defenseclaw") {
    $p = PidOf $name
    if ($p) { Stop-Process -Id $p -Force; Remove-Item (Join-Path $Run "$name.pid") -Force; Say "$name stopped" }
  }
}

# --- Claude Code -------------------------------------------------------------

function Set-ClaudeEnv {
  if (-not (PidOf "gateway")) { Fail "the gateway is not running: gas.ps1 start" }
  $c = Get-Claude; if (-not $c) { Fail "Claude Code is not installed" }
  $s = Get-Content (Join-Path $Run "session.json") -Raw | ConvertFrom-Json
  $m = if ($Model) { $Model } else { $s.model }
  if (-not $m) { Fail "no model: start Lemonade with a model, or pass -Model" }
  Get-ChildItem Env: | Where-Object { $_.Name -like "ANTHROPIC_*" } | ForEach-Object { Remove-Item "Env:$($_.Name)" }
  $env:CLAUDE_CONFIG_DIR = Join-Path $GasHome "claude"
  $env:CLAUDE_CODE_GIT_BASH_PATH = Get-GitBash
  $env:ANTHROPIC_BASE_URL = "http://127.0.0.1:$Port"
  $env:ANTHROPIC_AUTH_TOKEN = "gas-local"
  foreach ($k in "ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL") { Set-Item "Env:$k" $m }
  $env:API_TIMEOUT_MS = "1200000"
  $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
  $env:CLAUDE_CODE_ATTRIBUTION_HEADER = "0"
  $env:DISABLE_AUTOUPDATER = "1"
  # In -p mode Claude Code otherwise starts before the gateway's tools are listed.
  $env:MCP_CONNECTION_NONBLOCKING = "false"
  $cwd = Join-Path $GasHome "cwd"
  New-Item -ItemType Directory -Force -Path $env:CLAUDE_CONFIG_DIR, $cwd | Out-Null
  $gate = Get-Content (Join-Path $Stack "scripts\tool_gating.env.sh") -Raw
  $allowed = [regex]::Match($gate, 'AXIS_ALLOWED_TOOLS="\$\{AXIS_ALLOWED_TOOLS:-([^}]*)\}"').Groups[1].Value
  $denied = [regex]::Match($gate, 'AXIS_DISALLOWED_TOOLS="\$\{AXIS_DISALLOWED_TOOLS:-([^}]*)\}"').Groups[1].Value
  if (-not $allowed -or -not $denied) { Fail "could not read the tool lists from scripts\tool_gating.env.sh" }
  $script:ClaudeExe = $c
  $script:ClaudeCwd = $cwd
  $script:ClaudeArgs = @("--model", $m, "--mcp-config", (Join-Path $Run "mcp.json"), "--strict-mcp-config", "--allowedTools", $allowed, "--disallowedTools", $denied)
}

function Invoke-Claude([string]$text, [string]$out) {
  Set-ClaudeEnv
  Push-Location $script:ClaudeCwd
  try {
    & $script:ClaudeExe -p $text @script:ClaudeArgs --output-format stream-json --verbose > $out 2> "$out.err"
    return $LASTEXITCODE
  } finally { Pop-Location }
}

function Show-Result([string]$jsonl) {
  $last = Get-Content $jsonl | Where-Object { $_ -match '"type":"result"' } | Select-Object -Last 1
  if ($last) { ($last | ConvertFrom-Json).result } else { "(no result; see $jsonl.err)" }
}

function Show-Status {
  foreach ($name in "defenseclaw", "helper", "gateway") {
    $p = PidOf $name
    Say ("{0,-12} {1}" -f $name, $(if ($p) { "running (pid $p)" } else { "stopped" }))
  }
  $sf = Join-Path $Run "session.json"
  if ((PidOf "gateway") -and (Test-Path $sf)) {
    $s = Get-Content $sf -Raw | ConvertFrom-Json
    Say "session $($s.session), model $($s.model) at $($s.upstream)"
    Say "ledger $(Join-Path $s.data 'audit.db'); lease directories (synced back at session end) under $(Join-Path $s.data 'state')"
  }
}

# --- main --------------------------------------------------------------------

New-Item -ItemType Directory -Force -Path $GasHome, $Run, $Logs | Out-Null
switch ($Command) {
  "check" { if (Show-Check) { exit 0 } else { exit 1 } }
  "install" {
    if (-not (Show-Check)) { Fail "fix the items above, then run gas.ps1 install again" }
    Install-Npm
    Install-Vmm
    if (-not $NoDefenseClaw) { Install-DefenseClaw }
    Say "installed. Next: gas.ps1 start, then gas.ps1 claude -Prompt '...'"
  }
  "start" {
    $session = "win-" + (Get-Date -Format "yyyyMMdd-HHmmss")
    Start-Gas $Data $session
  }
  "stop" { Stop-Gas }
  "status" { Show-Status }
  "claude" {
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
    if (PidOf "gateway") { Fail "a gateway is running; gas.ps1 stop first" }
    $tag = Get-Date -Format "yyyyMMdd-HHmmss"
    $d = Join-Path $GasHome "e2e\$tag"
    Start-Gas $d "e2e-$tag"
    $t1 = "Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."
    $t2 = "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."
    Say "turn 1 (an investigation: ReadOnly)"; $r1 = Invoke-Claude $t1 (Join-Path $d "turn1.jsonl"); Say "  claude exit $r1"
    Say "turn 2 (a local build step: ExecuteLocal)"; $r2 = Invoke-Claude $t2 (Join-Path $d "turn2.jsonl"); Say "  claude exit $r2"
    $before = Get-ChildItem -Recurse -Filter results.txt (Join-Path $d "state") -ErrorAction SilentlyContinue | Select-Object -First 1
    $g = PidOf "gateway"
    & (Join-Path $Vmm "console-interrupt.exe") $g | Out-Null
    for ($i = 0; $i -lt 300 -and (Get-Process -Id $g -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 100 }
    Remove-Item (Join-Path $Run "gateway.pid") -Force -ErrorAction SilentlyContinue
    $n = Get-NodeExe
    $client = "file:///" + ((Join-Path $Stack "isolation_sandbox\client\isolation_sandbox.js") -replace '\\', '/')
    $live = & $n -e "import(process.argv[1]).then(async m => { const b = await m.controlRequest(process.argv[2], {operation:'list'}); process.stdout.write(String(b.handles.length)); })" $client $Pipe
    Stop-Gas
    $env:PLANE = "unified"; $env:E2E_BACKENDS = "openvmm"
    $env:E2E_RESULTS_BEFORE_END = $(if ($before) { "present" } else { "" }); $env:E2E_LIVE_SANDBOXES = "$live"
    & $n (Join-Path $Stack "scripts\verify_claude_session_microvm.mjs")
    $rc = $LASTEXITCODE
    Say "e2e $(if ($rc -eq 0) { 'PASSED' } else { 'FAILED' }); logs in $d"
    exit $rc
  }
}
