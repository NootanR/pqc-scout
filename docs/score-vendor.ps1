param(
    [Parameter(Mandatory=$true)][string]$CbomPath
)

if (-not (Test-Path $CbomPath)) {
    Write-Error "CBOM file not found: $CbomPath"
    exit 1
}

$cbom = Get-Content $CbomPath | ConvertFrom-Json
$kexMap = @{}

foreach ($c in $cbom.components) {
    if ($c.cryptoProperties.assetType -eq "algorithm" -and $c.cryptoProperties.algorithmProperties.primitive -eq "kem") {
        $ref = $c.'bom-ref' -replace '^crypto/algorithm/', ''
        if ($ref -match '@(.+)$') { $kexMap[$matches[1]] = $c.name }
    }
}

$results = @()
foreach ($c in $cbom.components) {
    if ($c.cryptoProperties.assetType -ne "certificate") { continue }
    $target = $c.'bom-ref' -replace '^crypto/certificate/', ''
    $kex = if ($kexMap.ContainsKey($target)) { $kexMap[$target] } else { "UNKNOWN" }

    # Replace the two $keyAlgo lines in docs\score-vendor.ps1 with:
    $spkiRef = $c.cryptoProperties.certificateProperties.subjectPublicKey
    $keyAlgo = if ($spkiRef) {
        ($spkiRef -replace '^crypto/algorithm/', '' -split '@')[0]
    } else {
        $algComp = $cbom.components | Where-Object {
            $_.cryptoProperties.assetType -eq "algorithm" -and
            $_.cryptoProperties.algorithmProperties.primitive -eq "signature" -and
            $_.'bom-ref' -like "*$target*"
        } | Select-Object -First 1
        if ($algComp) { $algComp.name } else { "UNKNOWN" }
    }
    if ($keyAlgo -match '^([^@]+)@') { $keyAlgo = $matches[1] }

    $expires = ($c.cryptoProperties.certificateProperties.notValidAfter).Substring(0, 10)
    $certInWarn = ($c.properties | Where-Object { $_.name -eq "pqc-scout:cert-in-ciad-2026-0063-warning" }).value

    # Scoring rubric (100 points max)
    $score = 0
    if ($kex -match "MLKEM") { $score += 50 } elseif ($kex -match "CurveP384|CurveP256|X25519") { $score += 15 }
    if ($certInWarn -eq "NONE" -or [string]::IsNullOrEmpty($certInWarn)) { $score += 25 }
    if ($keyAlgo -match "RSA-4096|ML-DSA|SLH-DSA") { $score += 15 } elseif ($keyAlgo -match "RSA-2048") { $score += 5 }
    if ([datetime]$expires -gt (Get-Date).AddDays(30)) { $score += 10 }

    $grade = if ($score -ge 75) { "PASS" } elseif ($score -ge 45) { "CONDITIONAL" } else { "FAIL" }

    $results += [PSCustomObject]@{
        Target      = $target
        KEX         = $kex
        CertKey     = $keyAlgo
        Expires     = $expires
        CertInP256  = if ($certInWarn -eq "NONE" -or [string]::IsNullOrEmpty($certInWarn)) { "OK" } else { "WARN" }
        Score       = $score
        Grade       = $grade
    }
}

$results | Sort-Object Score -Descending | Format-Table -AutoSize
