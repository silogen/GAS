# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Installs a native Windows desk on a GitHub-hosted runner and checks it with
# run.sh --check, for .github/workflows/windows-desk.yml. For each catalog it
# starts the desk, then expects:
#   - run.sh --check with that catalog's contract to pass;
#   - run.sh --check with the other catalog's contract to stop on the catalog;
#   - run.sh --check to stop once the catalog file changes after start;
#   - run.sh, which would run the journeys, to refuse: the windows driver
#     runs none yet (tests/developer_journeys/README.md, "Desk drivers").
# Then, as the runner's administrator with the Server service stopped, it
# expects run.sh --check to refuse the elevated shell.
# No model call is made: the runner reaches no model.
#
# The runner's account is an administrator, which gas.cmd refuses. So this
# script starts itself again with runas /trustlevel:0x20000, in the runner's
# desktop session with the Administrators group deny-only, and waits for it.
# A scheduled task as another account runs in session 0, where the
# low-integrity gateway fails to start (0xC0000142).
#
#   windows-runner.ps1               as the runner's administrator
#   windows-runner.ps1 -Inner DIR    what that starts

param([string]$Inner = "")
$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$Gas = Join-Path $Repo "stack\platforms\windows\gas.cmd"
$Bash = "C:\Program Files\Git\bin\bash.exe"

function Unix([string]$p) { "/" + $p.Substring(0, 1).ToLower() + ($p.Substring(2) -replace '\\', '/') }

if (-not $Inner) {
  $work = Join-Path $env:RUNNER_TEMP "gas-e2e"
  New-Item -ItemType Directory -Force -Path $work | Out-Null
  # The inner run has an environment of its own: it reads the job's token,
  # which downloads the pinned release, from a file only this account reads.
  $tok = Join-Path $work "token"
  Set-Content -Path $tok -Value $env:GITHUB_TOKEN -NoNewline
  & icacls $tok /inheritance:r /grant "${env:USERNAME}:R" | Out-Null
  # npm ci writes node_modules into the checkout.
  & icacls $Repo /grant "${env:USERNAME}:(OI)(CI)M" /T /Q | Out-Null
  & runas /trustlevel:0x20000 "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Inner `"$work`""
  $end = (Get-Date).AddMinutes(40)
  while (-not (Test-Path (Join-Path $work "done")) -and (Get-Date) -lt $end) { Start-Sleep -Seconds 10 }
  Remove-Item $tok -Force -ErrorAction SilentlyContinue
  $log = Join-Path $work "inner.log"
  if (Test-Path $log) { Get-Content $log }
  $results = Join-Path $work "results.txt"
  # This account is an administrator. With the Server service stopped, a
  # check that asks it (net session) cannot tell; the token still says so.
  $ErrorActionPreference = "Continue"
  Stop-Service LanmanServer -Force -ErrorAction SilentlyContinue
  $svc = (Get-Service LanmanServer -ErrorAction SilentlyContinue).Status
  & net session 2>&1 | Out-Null
  "Server service: $svc; net session exits $LASTEXITCODE"
  $desk = Join-Path $work "desk-admin.env"
  @("GAS_E2E_ENVIRONMENT=windows2025-github-local", "GAS_E2E_PLATFORM=windows", "GAS_E2E_DESK_USER=$env:USERNAME",
    "GAS_E2E_CATALOG=interactive", "GAS_E2E_MODEL_ROUTE=local") | Set-Content -Path $desk -Encoding ascii
  $out = & $Bash -lc "cd '$(Unix $Repo)' && tests/developer_journeys/run.sh --desk '$(Unix $desk)' --check" 2>&1 | ForEach-Object { "$_" }
  $rc = $LASTEXITCODE
  $out
  $ok = "$svc" -eq "Stopped" -and $rc -eq 2 -and ($out -join "`n") -match "runs as administrator"
  Add-Content $results ("run.sh --check as administrator, Server service {0}: exit {1}, want Stopped, 2 and /runs as administrator/ {2}" -f $svc, $rc, $(if ($ok) { "ok" } else { "FAIL" }))
  # Only a run that reached its last step says complete; one that stopped
  # early has fewer results, all of which may be ok.
  $state = if (Test-Path (Join-Path $work "done")) { (Get-Content (Join-Path $work "done") -Raw).Trim() } else { "" }
  $failed = $state -ne "complete" -or -not (Test-Path $results) -or
    @(Get-Content $results | Where-Object { $_ -notmatch ' ok$' }).Count -gt 0
  if ($failed) {
    $logs = Join-Path $env:USERPROFILE ".gas\logs"
    foreach ($f in "gateway.log", "broker.log", "helper.log", "approver.log", "defenseclaw.log") {
      $p = Join-Path $logs $f
      if (Test-Path $p) { "=== $f (last 40)"; Get-Content $p -Tail 40 }
    }
  }
  "=== results"
  if (Test-Path $results) { Get-Content $results }
  if (-not $state) { "the inner run did not finish in 40 minutes" } elseif ($state -ne "complete") { "the inner run $state" }
  if ($failed) { exit 1 }
  exit 0
}

$ErrorActionPreference = "Continue"
$log = Join-Path $Inner "inner.log"
$results = Join-Path $Inner "results.txt"

# Runs a step, logs its output and records whether it exited with WANT and,
# when given, printed EXPECT.
function Step([string]$name, [int]$want, [string]$expect, [scriptblock]$run) {
  Add-Content $log "=== $name"
  $out = & $run 2>&1 | ForEach-Object { "$_" }
  $rc = $LASTEXITCODE
  $out | Add-Content $log
  $ok = $rc -eq $want -and (-not $expect -or ($out -join "`n") -match $expect)
  $line = "{0}: exit {1}, want {2}{3} {4}" -f $name, $rc, $want, $(if ($expect) { " and /$expect/" } else { "" }), $(if ($ok) { "ok" } else { "FAIL" })
  Add-Content $results $line
  Add-Content $log $line
}

function Desk([string]$catalog) {
  $f = Join-Path $Inner "desk-$catalog.env"
  @(
    "GAS_E2E_ENVIRONMENT=windows2025-github-local",
    "GAS_E2E_PLATFORM=windows",
    "GAS_E2E_DESK_USER=$env:USERNAME",
    "GAS_E2E_APPROVER=$env:USERNAME",
    "GAS_E2E_CATALOG=$catalog",
    "GAS_E2E_MODEL_ROUTE=local"
  ) | Set-Content -Path $f -Encoding ascii
  return Unix $f
}

function RunSh([string]$desk, [string]$more) {
  & $Bash -lc "cd '$(Unix $Repo)' && tests/developer_journeys/run.sh --desk '$desk' $more"
}

$complete = $false
try {
  $env:GITHUB_TOKEN = Get-Content (Join-Path $Inner "token") -Raw
  Set-Location $Repo
  Step "gas.cmd install" 0 "" { & $Gas install }
  Remove-Item Env:GITHUB_TOKEN
  foreach ($c in "interactive", "production") {
    $other = if ($c -eq "interactive") { "production" } else { "interactive" }
    $mine = Desk $c; $theirs = Desk $other
    Step "gas.cmd start -Catalog $c" 0 "" { & $Gas start -Model no-model-call -NewWork -Catalog $c }
    Step "run.sh --check, $c desk" 0 "desk ok: .*$c catalog" { RunSh $mine "--check" }
    Step "run.sh --check, $c desk, $other contract" 2 "does not fit GAS_E2E_CATALOG=$other" { RunSh $theirs "--check" }
    # The catalog file changed after start, as it would be by an update.
    $cat = (Get-Content (Join-Path $env:USERPROFILE ".gas\run\session.json") -Raw | ConvertFrom-Json).catalog
    $bytes = [IO.File]::ReadAllBytes($cat)
    try {
      [IO.File]::AppendAllText($cat, "`n")
      Step "run.sh --check, $c desk, catalog changed after start" 2 "changed after gas.cmd start" { RunSh $mine "--check" }
    } finally { [IO.File]::WriteAllBytes($cat, $bytes) }
    Step "run.sh, $c desk" 2 "runs no journey yet" { RunSh $mine "" }
    Step "gas.cmd stop" 0 "" { & $Gas stop }
  }
  $complete = $true
} catch {
  Add-Content $log "stopped: $_"
} finally {
  Set-Content -Path (Join-Path $Inner "done") -Value $(if ($complete) { "complete" } else { "stopped before its last step (inner.log)" })
}
