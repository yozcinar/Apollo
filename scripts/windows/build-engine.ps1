# Builds the Windows engine (sunshine.exe) from this tree. Run in PowerShell with MSYS2 UCRT64 installed
# (cmake, ninja, gcc, nodejs/npm and the Apollo build dependencies from the upstream docs).
param(
 [string]$Msys2Bin = 'C:\msys64\ucrt64\bin',
 [string]$ProductManifest = (Join-Path $PSScriptRoot 'product-manifest-0.6.0-beta.6-199.json'),
 [string]$BuildDir = 'build'
)
$ErrorActionPreference = 'Stop'
$env:PATH = "$Msys2Bin;$env:PATH"
$src = Resolve-Path (Join-Path $PSScriptRoot '..\..')
git -C $src submodule update --init --recursive
cmake -S $src -B (Join-Path $src $BuildDir) -G Ninja `
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF `
  -DLUMA_MANAGED_UI=ON -DSUNSHINE_ENABLE_TRAY=OFF `
  "-DLUMA_PRODUCT_MANIFEST=$ProductManifest"
cmake --build (Join-Path $src $BuildDir) --parallel
Get-FileHash (Join-Path $src "$BuildDir\sunshine.exe") -Algorithm SHA256