param(
    [string] $Configuration = "Release",
    [string] $OutputDir = "bin\CefHost",
    [switch] $Archive
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$projectPath = Join-Path $repoRoot "Dalamud.CefHost\Dalamud.CefHost.csproj"
$publishRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $OutputDir))

if (Test-Path -LiteralPath $publishRoot) {
    Remove-Item -LiteralPath $publishRoot -Recurse -Force
}

New-Item -ItemType Directory -Force -Path $publishRoot | Out-Null

dotnet publish $projectPath `
    -c $Configuration `
    -r win-x64 `
    --self-contained false `
    -p:PublishSingleFile=false `
    -o $publishRoot

if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Get-ChildItem -Path $publishRoot -Filter *.pdb -Recurse | Remove-Item -Force -ErrorAction SilentlyContinue
Get-ChildItem -Path $publishRoot -Filter *.xml -Recurse | Remove-Item -Force -ErrorAction SilentlyContinue

$hashScript = Join-Path $repoRoot "tools\create_hashlist.ps1"
& $hashScript -ReleasePath $publishRoot

if ($Archive) {
    $sevenZip = Get-Command 7z -ErrorAction SilentlyContinue
    if (-not $sevenZip) {
        throw "7z executable not found in PATH."
    }

    $archivePath = Join-Path $publishRoot "cefhost.7z"
    if (Test-Path -LiteralPath $archivePath) {
        Remove-Item -LiteralPath $archivePath -Force
    }

    Push-Location -LiteralPath $publishRoot
    try {
        & $sevenZip.Source a -t7z $archivePath * -mx=9
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    } finally {
        Pop-Location
    }
}
