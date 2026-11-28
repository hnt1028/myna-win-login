# Sets the "Run as administrator" flag on a Windows shortcut (.lnk).
# ShellLinkDataFlags (DWORD at offset 0x14) bit 0x2000 = RunAsUser; its high byte is at offset 0x15.
# Keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
param([Parameter(Mandatory = $true)][string]$ShortcutPath)

if (-not (Test-Path -LiteralPath $ShortcutPath)) { exit 1 }
$bytes = [System.IO.File]::ReadAllBytes($ShortcutPath)
if ($bytes.Length -lt 0x16) { exit 2 }
$bytes[0x15] = $bytes[0x15] -bor 0x20
[System.IO.File]::WriteAllBytes($ShortcutPath, $bytes)
exit 0
