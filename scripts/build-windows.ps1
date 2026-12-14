<#
.SYNOPSIS
    Compiles ufdr-engine (Go, CGO_ENABLED=0) + ufdr_app (Flutter Windows x64)
    and packages the self-contained portable bundle dist\UFDRAnalyzer-win-x64.zip.
#>
[CmdletBinding()]
param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"

$RootDir   = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $RootDir "engine"
$AppDir    = Join-Path $RootDir "app"
$DistDir   = Join-Path $RootDir "dist"
$BundleDir = Join-Path $DistDir "UFDRAnalyzer"
$ZipPath   = Join-Path $DistDir "UFDRAnalyzer-win-x64.zip"

# Ensure local Flutter install is discovered if not already on PATH
if (-not (Get-Command flutter -ErrorAction SilentlyContinue)) {
    $localFlutter = Join-Path $env:LOCALAPPDATA "flutter\bin"
    if (Test-Path (Join-Path $localFlutter "flutter.bat")) {
        $env:PATH = "$localFlutter;$env:PATH"
    }
}

Write-Host "=== [1/5] Verificando toolchains ===" -ForegroundColor Cyan
go version
if ($LASTEXITCODE -ne 0) { throw "Go toolchain não encontrado." }
flutter --version
if ($LASTEXITCODE -ne 0) { throw "Flutter toolchain não encontrado." }

Write-Host "=== [2/5] Compilando motor Go (CGO_ENABLED=0, windows/amd64) ===" -ForegroundColor Cyan
Push-Location $EngineDir
try {
    $env:CGO_ENABLED = "0"
    $env:GOOS        = "windows"
    $env:GOARCH      = "amd64"
    if (-not $SkipTests) {
        go test ./...
        if ($LASTEXITCODE -ne 0) { throw "Falha nos testes do motor Go." }
    }
    $engineOut = Join-Path $EngineDir "ufdr-engine.exe"
    go build -trimpath -ldflags="-s -w" -o $engineOut ./cmd/ufdr-engine
    if ($LASTEXITCODE -ne 0) { throw "Falha ao compilar ufdr-engine.exe." }
    $sizeMB = [math]::Round((Get-Item $engineOut).Length / 1MB, 2)
    Write-Host "ufdr-engine.exe compilado com sucesso ($sizeMB MB)." -ForegroundColor Green
} finally {
    Pop-Location
}

Write-Host "=== [3/5] Compilando Flutter Desktop (Windows x64 Release) ===" -ForegroundColor Cyan
$devModeKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock"
$devModeVal = (Get-ItemProperty -Path $devModeKey -Name "AllowDevelopmentWithoutDevLicense" -ErrorAction SilentlyContinue).AllowDevelopmentWithoutDevLicense
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($devModeVal -ne 1 -and -not $isAdmin) {
    throw "Flutter Windows com plugins requer suporte a symlinks (Modo de Desenvolvedor do Windows). Ative em 'start ms-settings:developers' (ou execute em terminal elevado) e rode este script novamente."
}
Push-Location $AppDir
try {
    flutter pub get
    if ($LASTEXITCODE -ne 0) { throw "Falha em flutter pub get." }
    if (-not $SkipTests) {
        flutter test
        if ($LASTEXITCODE -ne 0) { throw "Falha nos testes do Flutter." }
    }
    flutter build windows --release
    if ($LASTEXITCODE -ne 0) { throw "Falha em flutter build windows --release." }
} finally {
    Pop-Location
}

Write-Host "=== [4/5] Montando bundle portável em $BundleDir ===" -ForegroundColor Cyan
$ReleaseDir = Join-Path $AppDir "build\windows\x64\runner\Release"
if (-not (Test-Path $ReleaseDir)) {
    throw "Diretório de release Flutter não encontrado: $ReleaseDir"
}

if (Test-Path $BundleDir) { Remove-Item -Recurse -Force $BundleDir }
New-Item -ItemType Directory -Path $BundleDir -Force | Out-Null
Copy-Item -Path (Join-Path $ReleaseDir "*") -Destination $BundleDir -Recurse -Force

$BinDir = Join-Path $BundleDir "bin"
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
Copy-Item -Path (Join-Path $EngineDir "ufdr-engine.exe") -Destination (Join-Path $BinDir "ufdr-engine.exe") -Force

# Validate mandatory self-contained bundle files
$requiredFiles = @(
    "ufdr_app.exe",
    "flutter_windows.dll",
    "sqlite3.dll",
    "data",
    "bin\ufdr-engine.exe"
)
foreach ($rel in $requiredFiles) {
    $full = Join-Path $BundleDir $rel
    if (-not (Test-Path $full)) {
        throw "Arquivo obrigatório ausente no bundle: $rel"
    }
}

Write-Host "=== [5/5] Empacotando $ZipPath ===" -ForegroundColor Cyan
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path $BundleDir -DestinationPath $ZipPath -CompressionLevel Optimal

$zipSizeMB = [math]::Round((Get-Item $ZipPath).Length / 1MB, 2)
Write-Host "Bundle portável criado com sucesso: $ZipPath ($zipSizeMB MB)" -ForegroundColor Green
