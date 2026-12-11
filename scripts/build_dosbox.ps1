# Build stock DOSBox-X with the RPC debugger agent on Windows (x64, Visual Studio 2022).
#
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build_dosbox.ps1 [-Dest .dosbox-x] [-Ref <tag>]
#
# The published Windows downloads use the Release configurations, which leave the agent out, so
# this clones the pinned release tag and builds its "Agent Debug SDL2" configuration instead.
# The executable lands in <Dest>\bin\x64\Agent Debug SDL2\dosbox-x.exe, which is where
# dbxxtender's launcher looks for it on Windows.
param(
    [string]$Dest = ".dosbox-x",
    [string]$Ref = "dosbox-x-v2026.12.01-ai"
)
$ErrorActionPreference = "Stop"
$Configuration = "Agent Debug SDL2"

function Find-MSBuild {
    $onPath = Get-Command msbuild -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
            -find "MSBuild\**\Bin\MSBuild.exe" | Select-Object -First 1
        if ($found) { return $found }
    }
    throw "MSBuild not found. Install Visual Studio 2022 (or its Build Tools) with the C++ desktop workload."
}

if (-not (Test-Path (Join-Path $Dest ".git"))) {
    git clone --depth 1 --branch $Ref https://github.com/joncampbell123/dosbox-x.git $Dest
    if ($LASTEXITCODE -ne 0) { throw "git clone failed" }
}

# The pinned tag's vs/config.h targets Windows XP, which hides CancelIoEx from the agent's
# named-pipe transport. Force-include a one-function declaration (scripts\windows\agent_compat.h)
# through the compiler's CL environment variable instead of patching the DOSBox-X tree.
$compat = Join-Path $PSScriptRoot "windows\agent_compat.h"
$env:CL = "/FI`"$compat`" $env:CL".Trim()

$msbuild = Find-MSBuild
Push-Location $Dest
try {
    & $msbuild -m vs/dosbox-x.sln -t:dosbox-x:Rebuild "-p:Configuration=$Configuration" -p:Platform=x64
    if ($LASTEXITCODE -ne 0) { throw "msbuild failed with exit code $LASTEXITCODE" }
    $exe = Join-Path "bin\x64\$Configuration" "dosbox-x.exe"
    if (-not (Test-Path $exe -PathType Leaf)) { throw "build finished but $exe is missing" }
    Write-Host "Built $((Resolve-Path $exe).Path)"
} finally {
    Pop-Location
}
