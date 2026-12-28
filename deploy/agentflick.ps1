# AgentFlick installer (Windows). One command, safe to re-run. PowerShell counterpart of deploy/agentflick.sh.
#
#   deploy\agentflick.cmd                   double-click it or run it from the command line (easiest)
#   .\deploy\agentflick.ps1                 lab (all services: agents, tools, shop, panel...)
#   .\deploy\agentflick.ps1 production      relay and panel only; for protecting real agents
#   .\deploy\agentflick.ps1 -NoOpen         do not open the panel in the browser after installing
#
# Requirements: Docker Desktop (Linux containers; running, showing "Engine running") and git. WSL, bash or openssl are NOT needed.
#
# What it does:
#   1. If .env is missing, creates it from .env.example.
#   2. Generates missing keys (PANEL_ADMIN_TOKEN; in production also AGENT_A_TOKEN). Never touches an existing key.
#      Keys are not printed. You do NOT need to know the admin key: monitoring, scanner, shop and attacker
#      screen work without it. It is needed only to change the mode and edit zones from the panel.
#   3. Stops if the other profile is running (both profiles use the same ports).
#   4. docker compose up --build -d --wait; then prints the addresses and opens the panel.
param(
  [ValidateSet("lab", "production")][string]$ProfileName = "lab",
  [switch]$NoOpen
)
# Docker commands write progress to stderr; in Windows PowerShell 5.1 "Stop" turns that into an error. Errors are checked by hand ($LASTEXITCODE).
$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Set-Location (Join-Path $PSScriptRoot "..")
$Root = (Get-Location).Path
$EnvFile = Join-Path $Root ".env"

function Info($m) { Write-Host "  $m" }
function Ok($m) { Write-Host "✓ $m" -ForegroundColor Green }
function Fail($m) { Write-Host "✗ $m" -ForegroundColor Red; exit 1 }

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "docker not found. Install Docker Desktop: https://docs.docker.com/desktop/setup/install/windows-install/" }
docker compose version *> $null
if ($LASTEXITCODE -ne 0) { Fail "docker compose (v2) not found. Update Docker Desktop" }
docker info *> $null
if ($LASTEXITCODE -ne 0) { Fail "Docker is not running. Open Docker Desktop, wait until it shows 'Engine running' and try again" }
$version = docker version --format '{{.Server.Version}}'
if (("$version".Split('.')[0] -as [int]) -lt 28) { Fail "Docker Engine 28 or newer is needed, this is ${version}: an older one leaves this machine open to the agents. Update Docker Desktop" }

# --- .env -----------------------------------------------------------------------------------------------
if (-not (Test-Path $EnvFile)) {
  Copy-Item (Join-Path $Root ".env.example") $EnvFile -ErrorAction Stop
  Ok ".env created (from .env.example)"
}

function Env-Lines() { if (Test-Path $EnvFile) { @(Get-Content $EnvFile) } else { @() } }

# Writes UTF-8 without BOM: Out-File and > redirection use another encoding in Windows PowerShell, which breaks Compose.
function Env-Save($lines) { [IO.File]::WriteAllLines($EnvFile, [string[]]$lines, (New-Object Text.UTF8Encoding $false)) }

function Env-Get($name) {
  $last = Env-Lines | Where-Object { $_ -match "^$([regex]::Escape($name))=" } | Select-Object -Last 1
  if ($last) { ($last -replace "^$([regex]::Escape($name))=", "").Trim() } else { "" }
}

function Env-Set($name, $value) {
  $lines = @(Env-Lines | Where-Object { $_ -notmatch "^$([regex]::Escape($name))=" })
  $lines += "$name=$value"
  Env-Save $lines
}

function Env-Unset($name) { Env-Save @(Env-Lines | Where-Object { $_ -notmatch "^$([regex]::Escape($name))=" }) }

function New-Key() {
  $b = New-Object byte[] 24
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($b)
  $rng.Dispose()
  ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

function Fill-Key($name) {  # generates only if empty
  if (-not (Env-Get $name)) { Env-Set $name (New-Key); Ok "$name generated" }
}

Fill-Key "PANEL_ADMIN_TOKEN"

if ($ProfileName -eq "production") {
  Fill-Key "AGENT_A_TOKEN"
  if (-not (Env-Get "RELAY_AUTH_UNAUTHENTICATED")) { Env-Set "RELAY_AUTH_UNAUTHENTICATED" "reject" }
  if (-not (Env-Get "RELAY_MODE")) {
    if (Env-Get "COMPOSE_FILE") { Fail "up to version 0.0.3 the mode was shield if .env did not say otherwise, and now it is strict, which refuses. Choose: write RELAY_MODE=strict or RELAY_MODE=shield into .env (docs/install.md, section 5)" }
    Env-Set "RELAY_MODE" "strict"
  }
  Env-Set "COMPOSE_FILE" "deploy/compose.yml"
  New-Item -ItemType Directory -Force (Join-Path $Root "deploy/production") -ErrorAction Stop | Out-Null
  $zones = Join-Path $Root "deploy/production/zones.yaml"
  if (-not (Test-Path $zones)) {
    Copy-Item (Join-Path $Root "deploy/zones.example.yaml") $zones -ErrorAction Stop
    Ok "zone file created: deploy/production/zones.yaml (fill in your own addresses)"
  }
  $other = "agentflick"
} else {
  Env-Unset "COMPOSE_FILE"
  $other = "agentflick-prod"
}

if (docker ps -q --filter "label=com.docker.compose.project=$other") {
  Fail "the other installation ($other) is running; it uses the same ports. Stop it first: docker compose -p $other down"
}

# --- start -----------------------------------------------------------------------------------------------
Write-Host "Building and starting ($ProfileName). The first run can take a few minutes..."
docker compose up --build -d --wait
if ($LASTEXITCODE -ne 0) {
  Fail "could not start. For details: docker compose logs  (make sure ports 8000, 8081 and 8082 are free)"
}
Ok "all services healthy"
docker compose ps --format "  {{.Service}}: {{.Status}}"

$port = Env-Get "PANEL_PORT"; if (-not $port) { $port = "8000" }
$panel = "http://127.0.0.1:$port"
Write-Host ""
Write-Host "Panel: $panel"
Info "The admin key is in .env (PANEL_ADMIN_TOKEN). It is needed only to change the mode from the panel."
Info "To see it: Select-String PANEL_ADMIN_TOKEN .env"
if ($ProfileName -eq "production") {
  Write-Host ""
  Info "Connecting an agent: the agent container joins only the 'agentflick-agents' network and uses this proxy:"
  Info "  HTTPS_PROXY=http://agent-a:<AGENT_A_TOKEN>@relay:8080"
  Info "A second agent goes on the network 'agentflick-agents-b'. Details: docs/install.md"
} else {
  Info "Shop: http://127.0.0.1:8081  ·  Attacker's screen: http://127.0.0.1:8082"
  Info "Change the mode (no key needed): docker compose exec relay python -m agentflick.relay.ctl mode strict"
  if (-not $NoOpen) { Start-Process $panel }
}
