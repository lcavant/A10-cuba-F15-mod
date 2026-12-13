# F-15 Mod V1.3 installer for A-10 Cuba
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
$ExePatch = Join-Path $PSScriptRoot "patches\A10CUBA.EXE.patch.zip"
$BundledExe = Join-Path $ModRoot "A10CUBA.EXE"
$ExeOriginal = "04C8DED65817DCE1603F38BCF54B577E1A6ED1A5E53D64E84342DF894C93CC60"
$ExePatched  = "B61763F32E828A8EC93955511DC75F11B6AC0B65498987C12B42F3BF6838AD4D"

function Write-Log([string]$Message) {
    $line = "{0}  {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message
    Write-Host $line
    try { Add-Content -Path $LogPath -Value $line -Encoding ASCII } catch { }
}

function Get-Sha([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return (Get-FileHash $Path -Algorithm SHA256).Hash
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

function Invoke-ExePatch([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $tmpDir = Join-Path $env:TEMP ("f15exepatch_" + [guid]::NewGuid().ToString("N"))
    [IO.Compression.ZipFile]::ExtractToDirectory($ExePatch, $tmpDir)
    try {
        $manifest = Get-Content (Join-Path $tmpDir "manifest.json") -Raw | ConvertFrom-Json
        if ((Get-Sha $Path) -ne $manifest.source_sha256) {
            throw "A10CUBA.EXE does not match the patch source build."
        }
        $ranges = Get-Content (Join-Path $tmpDir "prefix.json") -Raw | ConvertFrom-Json
        $append = [IO.File]::ReadAllBytes((Join-Path $tmpDir "append.bin"))
        $src = [IO.File]::ReadAllBytes($Path)
        if ($src.Length -ne [int]$manifest.source_size) {
            throw "A10CUBA.EXE size mismatch."
        }
        foreach ($r in $ranges) {
            $hex = [string]$r.bytes
            $n = [int]($hex.Length / 2)
            $b = New-Object byte[] $n
            for ($i = 0; $i -lt $n; $i++) {
                $b[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
            }
            [Array]::Copy($b, 0, $src, [int]$r.offset, $n)
        }
        $tmp = "$Path.f15tmp"
        $fs = [IO.File]::Open($tmp, [IO.FileMode]::Create, [IO.FileAccess]::Write)
        try {
            $fs.Write($src, 0, $src.Length)
            $fs.Write($append, 0, $append.Length)
        } finally {
            $fs.Close()
        }
        $newSha = Get-Sha $tmp
        if ($newSha -ne $manifest.target_sha256) {
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            throw "EXE patch verification failed: $newSha"
        }
        Move-Item $tmp $Path -Force
        Write-Log "patched A10CUBA.EXE to the tested loadout/AMRAAM build"
    } finally {
        Remove-Item $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Admin)) {
    Relaunch-Elevated
}

$GameDir = [IO.Path]::GetFullPath($GameDir.TrimEnd('\'))
Write-Log "F-15 Mod V1.3 installer"
Write-Log "Game directory: $GameDir"

$gameExe = Join-Path $GameDir "A10CUBA.EXE"
if (-not (Test-Path $gameExe)) {
    throw "A10CUBA.EXE not found in '$GameDir'. Pass -GameDir '<your A-10 Cuba folder>'."
}

if (Get-Process A10CUBA -ErrorAction SilentlyContinue) {
    throw "A10CUBA.EXE is running. Close the game and run the installer again."
}

$files = @(
    @{ Rel = "A10SIM.DLL";                  Dest = (Join-Path $GameDir "A10SIM.DLL");                  Sha = "170C6E026FDA1275CFFE682B749760E4EF783DF828116D44723FA84120B32297" },
    @{ Rel = "Missions\CubaModels.db";      Dest = (Join-Path $GameDir "Missions\CubaModels.db");      Sha = "13C98DBC677AE877D346005C268EB3CBEE46674200A6C28F87AC2683F0A449C8" },
    @{ Rel = "Media\EngineA-10.wav";        Dest = (Join-Path $GameDir "Media\EngineA-10.wav");        Sha = "65B9EFCC2167B531D4DF6AAA2321DB5D481280E40D814340A78073498D980A3F" }
)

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
    $exeBackup = Join-Path $BackupRoot "A10CUBA.EXE"
    if (Test-Path $exeBackup) {
        Copy-Item $exeBackup $gameExe -Force
        Write-Log "restored A10CUBA.EXE"
    } else {
        Write-Log "WARN: no A10CUBA.EXE backup found; leaving the EXE unchanged."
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

# The EXE may not have been backed up by an older installer; add it before touching it.
$exeBackup = Join-Path $BackupRoot "A10CUBA.EXE"
if (-not (Test-Path $exeBackup)) {
    Copy-Item $gameExe $exeBackup -Force
    Write-Log "backed up A10CUBA.EXE"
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

# EXE-side loadout/AMRAAM menu patch.
$exeSha = Get-Sha $gameExe
if ($exeSha -eq $ExePatched) {
    Write-Log "A10CUBA.EXE is already the patched loadout build; EXE patch not needed."
} elseif ($exeSha -eq $ExeOriginal) {
    if (Test-Path $ExePatch) {
        Invoke-ExePatch $gameExe
    } elseif (Test-Path $BundledExe) {
        $bundleSha = Get-Sha $BundledExe
        if ($bundleSha -ne $ExePatched) { throw "Bundled A10CUBA.EXE checksum mismatch: $bundleSha" }
        Copy-Item $BundledExe $gameExe -Force
        if ((Get-Sha $gameExe) -ne $ExePatched) { throw "Bundled EXE install failed verification." }
        Write-Log "installed the bundled A10CUBA.EXE (tested loadout build)"
    } else {
        Write-Log "WARN: no EXE patch or bundled EXE found; loadout menu patch not applied."
    }
} else {
    if (Test-Path $BundledExe) {
        $bundleSha = Get-Sha $BundledExe
        if ($bundleSha -ne $ExePatched) { throw "Bundled A10CUBA.EXE checksum mismatch: $bundleSha" }
        Copy-Item $BundledExe $gameExe -Force
        if ((Get-Sha $gameExe) -ne $ExePatched) { throw "Bundled EXE install failed verification." }
        Write-Log "replaced unrecognised A10CUBA.EXE with the tested loadout build"
    } else {
        Write-Log "WARN: A10CUBA.EXE is not a recognised build: $exeSha"
        Write-Log "WARN: the three mod files were installed, but the loadout/AMRAAM menu patch was not applied."
        Write-Log "WARN: use the tested A-10 Cuba build or the provided vanilla package for the full feature set."
    }
}

Write-Log "Done. Run verify.ps1 to re-check, or install.ps1 -Restore to roll back."

