param(
    [string]$Version = "dev",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"

Write-Host "[1/4] Running Go unit tests..." -ForegroundColor Cyan
go test -count=1 ./...

Write-Host "[2/4] Generating Windows UAC manifest & icon resource (.syso)..." -ForegroundColor Cyan
go run ./cmd/genrsrc -o cmd/memscope/resource_windows_amd64.syso

Write-Host "[3/4] Building standalone Windows x64 MemScope.exe..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$outName = if ($Version -eq "dev") { "MemScope.exe" } else { "MemScope-$Version-windows-amd64.exe" }
$outPath = Join-Path $OutDir $outName

$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
go build -trimpath -ldflags="-H windowsgui -s -w" -o $outPath ./cmd/memscope

Write-Host "[4/4] Computing SHA256 checksum..." -ForegroundColor Cyan
$hash = (Get-FileHash -Algorithm SHA256 $outPath).Hash.ToLower()
"$hash  $outName" | Out-File -Encoding ascii (Join-Path $OutDir "SHA256SUMS.txt")

Write-Host "Build succeeded: $outPath" -ForegroundColor Green
Write-Host "SHA256: $hash" -ForegroundColor Green
