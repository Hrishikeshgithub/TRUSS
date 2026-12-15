# Loads deploy/.env into this PowerShell session for local development.
#
# Usage (dot-source so the variables stay in your session):
#   . .\scripts\dev-env.ps1
#
# Sets: DATABASE_URL, TRUSS_TEST_DATABASE_URL, TRUSS_ENROLL_KEY, TRUSS_RELAY_SECRET,
# TRUSS_RELAY_ADDR (tcp://127.0.0.1:8443) and TRUSS_RELAY_LISTEN.
# Secrets come from deploy/.env, which is git-ignored. Nothing is printed.

$envFile = Join-Path $PSScriptRoot "..\deploy\.env"
if (-not (Test-Path $envFile)) {
    Write-Error "deploy/.env not found. Copy deploy/.env.example to deploy/.env and set your own values."
    return
}

$vars = @{}
Get-Content $envFile | ForEach-Object {
    if ($_ -match '^\s*([A-Z_][A-Z0-9_]*)=(.*)$') { $vars[$Matches[1]] = $Matches[2] }
}

foreach ($required in 'POSTGRES_PASSWORD', 'TRUSS_ENROLL_KEY', 'TRUSS_RELAY_SECRET') {
    if (-not $vars.ContainsKey($required)) {
        Write-Error "deploy/.env must define $required (see deploy/.env.example)."
        return
    }
}

$dsn = "postgres://truss:$($vars['POSTGRES_PASSWORD'])@127.0.0.1:5432/truss?sslmode=disable"
$env:DATABASE_URL = $dsn
$env:TRUSS_TEST_DATABASE_URL = $dsn
$env:TRUSS_ENROLL_KEY = $vars['TRUSS_ENROLL_KEY']
$env:TRUSS_RELAY_SECRET = $vars['TRUSS_RELAY_SECRET']
$env:TRUSS_RELAY_LISTEN = "127.0.0.1:8443"
$env:TRUSS_RELAY_ADDR = "tcp://127.0.0.1:8443"
Write-Host "Loaded database, enrollment and relay settings from deploy/.env"
