# F-15 Mod V1.3 verifier
[CmdletBinding()]
param(
    [string]$GameDir = "C:\Program Files (x86)\CGN\A-10 Cuba"
)

$ErrorActionPreference = "Stop"
$GameDir = [IO.Path]::GetFullPath($GameDir.TrimEnd('\'))
$ExeOriginal = "04C8DED65817DCE1603F38BCF54B577E1A6ED1A5E53D64E84342DF894C93CC60"
$ExePatched  = "B61763F32E828A8EC93955511DC75F11B6AC0B65498987C12B42F3BF6838AD4D"
$expected = @(
    @{ Rel = "A10SIM.DLL";             Sha = "170C6E026FDA1275CFFE682B749760E4EF783DF828116D44723FA84120B32297" },
    @{ Rel = "Missions\CubaModels.db"; Sha = "13C98DBC677AE877D346005C268EB3CBEE46674200A6C28F87AC2683F0A449C8" },
    @{ Rel = "Media\EngineA-10.wav";   Sha = "65B9EFCC2167B531D4DF6AAA2321DB5D481280E40D814340A78073498D980A3F" }
)

$fail = 0
foreach ($f in $expected) {
    $p = Join-Path $GameDir $f.Rel
    if (-not (Test-Path $p)) {
        Write-Host ("FAIL  {0}  (missing)" -f $f.Rel)
        $fail++
        continue
    }
    $sha = (Get-FileHash $p -Algorithm SHA256).Hash
    if ($sha -eq $f.Sha) {
        Write-Host ("PASS  {0}" -f $f.Rel)
    } else {
        Write-Host ("FAIL  {0}" -f $f.Rel)
        Write-Host ("      got      {0}" -f $sha)
        Write-Host ("      expected {0}" -f $f.Sha)
        $fail++
    }
}

$exe = Join-Path $GameDir "A10CUBA.EXE"
if (Test-Path $exe) {
    $exeSha = (Get-FileHash $exe -Algorithm SHA256).Hash
    if ($exeSha -eq $ExePatched) {
        Write-Host "PASS  A10CUBA.EXE  (patched loadout/AMRAAM menu)"
    } elseif ($exeSha -eq $ExeOriginal) {
        Write-Host "WARN  A10CUBA.EXE  (original build; run install.ps1 to apply the loadout menu patch)"
    } else {
        Write-Host "WARN  A10CUBA.EXE  (unknown build)"
        Write-Host ("      got      {0}" -f $exeSha)
        Write-Host ("      expected {0} (patched) or {1} (original)" -f $ExePatched, $ExeOriginal)
    }
} else {
    Write-Host "WARN  A10CUBA.EXE  (missing)"
}

if ($fail -eq 0) {
    Write-Host "All mod files verified."
    exit 0
} else {
    Write-Host "$fail file(s) failed verification."
    exit 1
}

