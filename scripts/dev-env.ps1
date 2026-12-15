# Loads deploy/.env into this PowerShell session for local development.
#
# Usage (dot-source so the variables stay in your session):
#   . .\scripts\dev-env.ps1
#
# Sets: DATABASE_URL, TRUSS_TEST_DATABASE_URL, TRUSS_ENROLL_KEY.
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

if (-not $vars.ContainsKey('POSTGRES_PASSWORD') -or -not $vars.ContainsKey('TRUSS_ENROLL_KEY')) {
    Write-Error "deploy/.env must define POSTGRES_PASSWORD and TRUSS_ENROLL_KEY."
    return
}

$dsn = "postgres://truss:$($vars['POSTGRES_PASSWORD'])@127.0.0.1:5432/truss?sslmode=disable"
$env:DATABASE_URL = $dsn
$env:TRUSS_TEST_DATABASE_URL = $dsn
$env:TRUSS_ENROLL_KEY = $vars['TRUSS_ENROLL_KEY']
Write-Host "Loaded DATABASE_URL, TRUSS_TEST_DATABASE_URL and TRUSS_ENROLL_KEY from deploy/.env"
