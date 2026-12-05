# F-15 Mod V1 verifier
[CmdletBinding()]
param(
    [string]$GameDir = "C:\Program Files (x86)\CGN\A-10 Cuba"
)

$ErrorActionPreference = "Stop"
$GameDir = [IO.Path]::GetFullPath($GameDir.TrimEnd('\'))
$expected = @(
    @{ Rel = "A10SIM.DLL";             Sha = "63CFAFB905516B5F4905DAD2311763410ACCA57B162E307BB930BBD4AE0DB643" },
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

if ($fail -eq 0) {
    Write-Host "All mod files verified."
    exit 0
} else {
    Write-Host "$fail file(s) failed verification."
    exit 1
}
