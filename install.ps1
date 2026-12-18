$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ShareDir = Join-Path $env:LOCALAPPDATA "kc-keychain"
$BinDir = Join-Path $env:USERPROFILE ".local\bin"

if (-not (Test-Path (Join-Path $RepoDir "dist\cli.js"))) {
  Push-Location $RepoDir
  try { npm run build } finally { Pop-Location }
}

New-Item -ItemType Directory -Force -Path (Join-Path $ShareDir "dist") | Out-Null
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Copy-Item -Recurse -Force (Join-Path $RepoDir "dist\*") (Join-Path $ShareDir "dist")
Copy-Item -Force (Join-Path $RepoDir "package.json") (Join-Path $ShareDir "package.json")

$Launcher = Join-Path $BinDir "kc.cmd"
Set-Content -Path $Launcher -Encoding Ascii -Value "@echo off`r`nnode ""%LOCALAPPDATA%\kc-keychain\dist\cli.js"" %*`r`n"
Write-Host "Installed kc-keychain to $ShareDir and launcher $Launcher"
