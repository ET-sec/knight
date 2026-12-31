# Writes what powershell-yaml 0.4.12 itself gives for each YAML file beside this script, one JSON line per value, for
# tests/test_make_atomic_json.py to hold scripts/make_atomic_json.py to (the read of 14 B, L4). The image that answers
# from stored trees holds no such module, so this runs once in the last invoke-atomic image that does, with no network:
#
#   docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     --user 65534:65534 -v <folder>:/in:ro --entrypoint /opt/microsoft/powershell/7/pwsh <image> \
#     -NoLogo -NoProfile -NonInteractive -File /in/record-powershell-yaml.ps1 > powershell-yaml-0.4.12.jsonl
#
# <folder> holds this file, invoke-atomic/allowlist.yaml and every tests/fixtures/invoke-atomic/T*.yaml, and nothing else.
# The first line names the format and the module's version. Every other line is one value: its file's SHA-256, its place
# as a list of keys and indexes, the .NET type the module gave it, and the value, or for a mapping or a list its count.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module /opt/microsoft/powershell/7/Modules/powershell-yaml/0.4.12/powershell-yaml.psd1 *> $null

function Write-Line($Row) { [Console]::Out.Write((ConvertTo-Json -Compress -Depth 4 -InputObject $Row) + "`n") }

function Write-Value([string]$Sha, [object[]]$At, $Value) {
    if ($null -eq $Value) { Write-Line ([ordered]@{ sha256 = $Sha; at = $At; type = 'null'; value = $null }); return }
    $Type = $Value.GetType().Name
    if ($Value -is [System.Collections.IDictionary]) {
        Write-Line ([ordered]@{ sha256 = $Sha; at = $At; type = $Type; value = $Value.Count })
        foreach ($Entry in $Value.GetEnumerator()) { Write-Value $Sha ($At + @($Entry.Key)) $Entry.Value }
        return
    }
    if ($Value -is [System.Collections.IList]) {
        Write-Line ([ordered]@{ sha256 = $Sha; at = $At; type = $Type; value = $Value.Count })
        for ($N = 0; $N -lt $Value.Count; $N++) { Write-Value $Sha ($At + @($N)) $Value[$N] }
        return
    }
    Write-Line ([ordered]@{ sha256 = $Sha; at = $At; type = $Type; value = $Value })
}

Write-Line ([ordered]@{ format = 'knight-powershell-yaml-record/1'; module = "$((Get-Module powershell-yaml).Version)" })
foreach ($File in @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.yaml' | Sort-Object Name)) {
    $Sha = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    # Read and handed over as Get-AtomicTechnique does it.
    Write-Value $Sha @() (ConvertFrom-Yaml -Yaml (Get-Content -LiteralPath $File.FullName -Raw))
}
