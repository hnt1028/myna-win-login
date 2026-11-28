# Builds the installer (Setup.exe).
# Run from the repository root:
#   powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
# Note: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$stage = Join-Path $PSScriptRoot 'stage'
New-Item -ItemType Directory -Force -Path $stage | Out-Null

# 1) Build the Credential Provider DLL with MSVC
# Locate Visual Studio (Build Tools or full edition) with the C++ toolset via vswhere.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) { throw 'vswhere.exe not found (Visual Studio installer missing).' }
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vsPath) { throw 'Visual Studio with the C++ toolset not found.' }
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw 'vcvars64.bat not found.' }
$credDir = Join-Path $root 'CredProvider'
$cmd = "`"$vcvars`" >nul && cd /d `"$credDir`" && cl /nologo /utf-8 /EHsc /W3 /LD /DUNICODE /D_UNICODE CredProvider.cpp CardAuth.cpp /Fe:`"$stage\JpkiCredProvider.dll`" /link /DEF:CredProvider.def winscard.lib bcrypt.lib crypt32.lib advapi32.lib ole32.lib credui.lib secur32.lib"
cmd /c $cmd
if ($LASTEXITCODE -ne 0) { throw 'DLL build failed.' }

# 2) Publish SecretManager as a single self-contained exe
$smDir = Join-Path $root 'SecretManager'
dotnet publish "$smDir" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o "$stage\sm-publish"
if ($LASTEXITCODE -ne 0) { throw 'SecretManager publish failed.' }
Copy-Item -Force "$stage\sm-publish\SecretManager.exe" $stage

# 3) Create the installer with Inno Setup 6
$iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
if (-not (Test-Path $iscc)) { $iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" }
if (-not (Test-Path $iscc)) { throw 'Inno Setup 6 (ISCC.exe) not found.' }
Push-Location $PSScriptRoot
try {
    & $iscc 'JpkiCredProvider.iss'
    if ($LASTEXITCODE -ne 0) { throw 'Installer build failed.' }
} finally {
    Pop-Location
}
Get-ChildItem (Join-Path $PSScriptRoot 'output') -Filter '*.exe' | Select-Object Name, Length | Format-Table -AutoSize | Out-String
