#!/usr/bin/env pwsh
# Rebuild and (re)start all Docker containers so the latest code is always running.
# Usage: ./start.ps1 [-Foreground] [-FrontendOnly]

param(
    [switch]$Foreground,
    # Restart only the Vite frontend server (fast reload of .env / MSAL config,
    # no full rebuild of the other services).
    [switch]$FrontendOnly
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $scriptDir

try {
    if ($FrontendOnly) {
        Write-Host "Restarting the Vite frontend server..." -ForegroundColor Cyan
        docker compose up -d --force-recreate --no-deps frontend
        return
    }

    Write-Host "Stopping and removing existing containers..." -ForegroundColor Cyan
    docker compose down --remove-orphans

    Write-Host "Rebuilding images..." -ForegroundColor Cyan
    docker compose build

    Write-Host "Starting containers..." -ForegroundColor Cyan
    if ($Foreground) {
        docker compose up --force-recreate
    }
    else {
        docker compose up -d --force-recreate
    }
}
finally {
    Pop-Location
}
