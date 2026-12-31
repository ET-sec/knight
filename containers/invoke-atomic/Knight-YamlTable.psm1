# ConvertFrom-Yaml for the invoke-atomic image, with no YAML parser in it (the owner's answer of 2026-12-22, B).
#
# Invoke-AtomicRedTeam and run.ps1 each call ConvertFrom-Yaml on a file the build pinned. scripts/make_atomic_json.py read
# those files at review time and wrote what powershell-yaml 0.4.12 gives for each as /opt/knight/yaml/<sha256>.json, named
# by the SHA-256 of the file's bytes. This function hashes the text it is given and returns the tree stored under that
# hash; a text with no stored tree, one byte off a reviewed file included, is refused in fixed words. Nothing here parses
# YAML, and nothing here quotes the text.
#
# The values come back as powershell-yaml returns them: a plain hashtable for a mapping, a generic list for a sequence, and
# a string, a boolean, a 32-bit integer or null for a value.
Set-StrictMode -Version 3.0
$Trees = '/opt/knight/yaml'
$Format = 'knight-yaml-tree/1'
$MaxText = 65536

function Expand-KnightTree($Node) {
    if ($null -eq $Node) { return $null }
    if ($Node -is [System.Collections.IDictionary]) {
        $Into = @{}
        # By entry and never by .Keys, which a stored key of that name would answer in its place.
        foreach ($Entry in $Node.GetEnumerator()) { $Into[[string]$Entry.Key] = Expand-KnightTree $Entry.Value }
        return $Into
    }
    if ($Node -is [array]) {
        $List = [System.Collections.Generic.List[object]]::new()
        foreach ($Item in $Node) { $List.Add((Expand-KnightTree $Item)) }
        return , $List
    }
    if ($Node -is [bool]) { return $Node }
    if ($Node -is [long] -or $Node -is [int]) { return [int]$Node }
    # Each string is stored after `s:`, so ConvertFrom-Json never reads one as a date.
    if ($Node -is [string] -and $Node.StartsWith('s:', [System.StringComparison]::Ordinal)) { return $Node.Substring(2) }
    throw 'knight-yaml: a stored tree holds a value of another type'
}

function ConvertFrom-Yaml {
    [CmdletBinding()]
    param([Parameter(Mandatory, Position = 0)][string]$Yaml)
    if ($Yaml.Length -gt $MaxText) { throw 'knight-yaml: the text is over the size a reviewed file may have' }
    $Bytes = [System.Text.UTF8Encoding]::new($false, $true).GetBytes($Yaml)
    $Hash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
    $Path = "$Trees/$Hash.json"
    if (-not [System.IO.File]::Exists($Path)) { throw 'knight-yaml: the text is none of the reviewed files' }
    $Doc = ConvertFrom-Json -AsHashtable -InputObject ([System.IO.File]::ReadAllText($Path))
    if ($Doc['format'] -cne $Format -or $Doc['sha256'] -cne $Hash) { throw 'knight-yaml: the stored tree is not this text''s' }
    return Expand-KnightTree $Doc['tree']
}

Export-ModuleMember -Function ConvertFrom-Yaml
