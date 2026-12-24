<#
.SYNOPSIS
  Builds the self-contained DefSIEM Windows agent package (no Python needed on targets).
.DESCRIPTION
  Runs on a connected Windows build host with the same Python minor version as the embedded
  runtime (default: the interpreter running this script). Produces
    <OutDir>\defsiem-agent-<version>-windows-amd64.zip
  containing an embeddable CPython, DefSIEM and all dependencies, install.ps1, agent.yml and
  SHA256SUMS. The package is smoke-tested before it is zipped.
.EXAMPLE
  pwsh packaging\windows\build.ps1 -OutDir output\windows
#>
[CmdletBinding()]
param(
    [string]$OutDir = "output\windows",
    [string]$Python = "python",
    [string]$Source = (Resolve-Path "$PSScriptRoot\..\..").Path
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$pyVersion = (& $Python -c "import platform; print(platform.python_version())").Trim()
$pyTag = (& $Python -c "import sys; print('python%d%d' % sys.version_info[:2])").Trim()
$version = [regex]::Match((Get-Content "$Source\src\defsiem\__init__.py" -Raw), '__version__ = "(.+?)"').Groups[1].Value
if (-not $version) { throw "could not read __version__" }
Write-Host "==> DefSIEM $version agent package, embedded CPython $pyVersion"

$name = "defsiem-agent-$version-windows-amd64"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$stage = Join-Path $OutDir $name
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path "$stage\python" | Out-Null

# 1. Embeddable CPython (official python.org build)
$embedZip = Join-Path $env:TEMP "python-$pyVersion-embed-amd64.zip"
if (-not (Test-Path $embedZip)) {
    Invoke-WebRequest -Uri "https://www.python.org/ftp/python/$pyVersion/python-$pyVersion-embed-amd64.zip" -OutFile $embedZip
}
Expand-Archive -Path $embedZip -DestinationPath "$stage\python" -Force

# 2. DefSIEM + dependencies into the embedded site-packages
#    DefSIEM is built into a wheel first; dependencies must come as binary wheels (no compilers on targets).
$wheelDir = Join-Path $env:TEMP "defsiem-wheel-$version"
if (Test-Path $wheelDir) { Remove-Item -Recurse -Force $wheelDir }
& $Python -m pip wheel --quiet --no-cache-dir --no-deps --wheel-dir $wheelDir "$Source"
if ($LASTEXITCODE -ne 0) { throw "building the DefSIEM wheel failed" }
$wheel = (Get-ChildItem "$wheelDir\defsiem-*.whl" | Select-Object -First 1).FullName
& $Python -m pip install --quiet --no-cache-dir --only-binary=:all: --upgrade --target "$stage\python\Lib\site-packages" $wheel
if ($LASTEXITCODE -ne 0) { throw "pip install failed" }

# 3. Enable site-packages in the embedded interpreter
$pth = Join-Path "$stage\python" "$pyTag._pth"
@("$pyTag.zip", ".", "Lib\site-packages", "import site") | Set-Content -Encoding ascii -Path $pth

# 4. Installer, configuration, licence
Copy-Item "$PSScriptRoot\install.ps1" "$stage\install.ps1"
Copy-Item "$PSScriptRoot\agent.yml" "$stage\agent.yml"
Copy-Item "$Source\LICENSE" "$stage\LICENSE.txt"

# 5. Smoke test the packaged runtime in isolation
$env:PYTHONNOUSERSITE = "1"
& "$stage\python\python.exe" -m defsiem --version
if ($LASTEXITCODE -ne 0) { throw "packaged runtime failed to start" }
& "$stage\python\python.exe" -m defsiem rules validate | Out-Null
if ($LASTEXITCODE -ne 0) { throw "packaged rule validation failed" }
& "$stage\python\python.exe" -c "import ctypes; from defsiem.agent.windows_eventlog import _Api; _Api()"
if ($LASTEXITCODE -ne 0) { throw "wevtapi binding failed" }

# 6. Checksums (relative paths, forward slashes) and archive
$files = Get-ChildItem -Recurse -File $stage | Where-Object { $_.Name -ne "SHA256SUMS" } | Sort-Object FullName
$lines = foreach ($f in $files) {
    $rel = $f.FullName.Substring($stage.Length + 1).Replace("\", "/")
    "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 $f.FullName).Hash.ToLower(), $rel
}
$lines | Set-Content -Encoding ascii -Path "$stage\SHA256SUMS"
$zip = Join-Path $OutDir "$name.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $stage -DestinationPath $zip
Write-Host "==> $zip ($([math]::Round((Get-Item $zip).Length / 1MB, 1)) MB)"
