# F-15 Mod V1 installer for A-10 Cuba
# Usage:
#   .\install.ps1
#   .\install.ps1 -GameDir "D:\Games\A-10 Cuba"
#   .\install.ps1 -Restore
[CmdletBinding()]
param(
    [string]$GameDir = "C:\Program Files (x86)\CGN\A-10 Cuba",
    [switch]$Restore,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$PackageRoot = Split-Path -Parent $PSScriptRoot
$ModRoot = Join-Path $PackageRoot "mod"
$BackupRoot = Join-Path $PackageRoot "backup\vanilla"
$LogPath = Join-Path $PackageRoot "install.log"

function Write-Log([string]$Message) {
    $line = "{0}  {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
    Write-Host $line
    try { Add-Content -Path $LogPath -Value $line -Encoding ASCII } catch { }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Relaunch-Elevated {
    $argList = @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`"",
        "-GameDir", "`"$GameDir`""
    )
    if ($Restore) { $argList += "-Restore" }
    if ($Force) { $argList += "-Force" }
    Write-Host "Requesting administrator rights..."
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not (Test-Admin)) {
    Relaunch-Elevated
}

$GameDir = [IO.Path]::GetFullPath($GameDir.TrimEnd('\'))
Write-Log "F-15 Mod V1 installer"
Write-Log "Game directory: $GameDir"

$gameExe = Join-Path $GameDir "A10CUBA.EXE"
if (-not (Test-Path $gameExe)) {
    throw "A10CUBA.EXE not found in '$GameDir'. Pass -GameDir '<your A-10 Cuba folder>'."
}

if (Get-Process A10CUBA -ErrorAction SilentlyContinue) {
    throw "A10CUBA.EXE is running. Close the game and run the installer again."
}

$files = @(
    @{ Rel = "A10SIM.DLL";                  Dest = (Join-Path $GameDir "A10SIM.DLL");                  Sha = "63CFAFB905516B5F4905DAD2311763410ACCA57B162E307BB930BBD4AE0DB643" },
    @{ Rel = "Missions\CubaModels.db";      Dest = (Join-Path $GameDir "Missions\CubaModels.db");      Sha = "13C98DBC677AE877D346005C268EB3CBEE46674200A6C28F87AC2683F0A449C8" },
    @{ Rel = "Media\EngineA-10.wav";        Dest = (Join-Path $GameDir "Media\EngineA-10.wav");        Sha = "65B9EFCC2167B531D4DF6AAA2321DB5D481280E40D814340A78073498D980A3F" }
)

function Get-Sha([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return (Get-FileHash $Path -Algorithm SHA256).Hash
}

if ($Restore) {
    if (-not (Test-Path $BackupRoot)) {
        throw "No backup found at '$BackupRoot'. Nothing to restore."
    }
    Write-Log "Restoring original files from backup..."
    foreach ($f in $files) {
        $backupFile = Join-Path $BackupRoot $f.Rel
        if (-not (Test-Path $backupFile)) {
            Write-Log "WARN: missing backup for $($f.Rel)"
            continue
        }
        Copy-Item $backupFile $f.Dest -Force
        Write-Log "restored $($f.Rel)"
    }
    Write-Log "Restore complete."
    exit 0
}

# First-run backup: keep the user's originals, never overwrite an existing backup.
if (-not (Test-Path $BackupRoot)) {
    New-Item -ItemType Directory -Path $BackupRoot -Force | Out-Null
    foreach ($f in $files) {
        if (Test-Path $f.Dest) {
            $backupFile = Join-Path $BackupRoot $f.Rel
            $dir = Split-Path -Parent $backupFile
            if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            Copy-Item $f.Dest $backupFile -Force
            Write-Log "backed up $($f.Rel)"
        }
    }
} else {
    Write-Log "Existing backup kept at $BackupRoot"
}

Write-Log "Installing mod files..."
foreach ($f in $files) {
    $src = Join-Path $ModRoot $f.Rel
    if (-not (Test-Path $src)) { throw "Mod file missing: $src" }
    $srcSha = Get-Sha $src
    if ($srcSha -ne $f.Sha) { throw "Mod file checksum mismatch: $($f.Rel)" }
    $destDir = Split-Path -Parent $f.Dest
    if (-not (Test-Path $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    Copy-Item $src $f.Dest -Force
    $liveSha = Get-Sha $f.Dest
    if ($liveSha -ne $f.Sha) { throw "Installed file checksum mismatch: $($f.Rel)" }
    Write-Log "installed $($f.Rel)"
}

Write-Log "Done. Run verify.ps1 to re-check, or install.ps1 -Restore to roll back."
