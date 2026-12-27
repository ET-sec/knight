# The image's build-time self-test. The Dockerfile runs it with no network
# as the image's own user, after run.ps1 and the logger are in place; any failed check fails the build.
#
# It checks these, offline:
# - Knight-ExecutionLogger.psm1: one Write-ExecutionLog leaves exactly one row, with the fixed keys and whole numbers
#   only; and Get-KnightTestOutcome, which sets run.ps1's exit code, follows the test's own outcome: 0 for one row of
#   this test with exit code 0, 5 for a non-zero exit, a missing log, two rows, another test's row or a non-numeric code.
# - run.ps1: each of its seven arguments, given with a trailing line feed, is refused (exit 3); the same arguments
#   without it pass every check and stop at the session, which cannot open with no network (exit 4); an execution log
#   path that already exists is refused (exit 3); a log path in a missing folder, or in one this user cannot write, is
#   refused (exit 3), and the clean run leaves the empty log it made at the check.
# - The build leaves no file behind: the folder this test writes in is removed at its end, and the test checks that it
#   is gone before it says ok.
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$env:PSModulePath = '/opt/microsoft/powershell/7/Modules'
Import-Module /opt/knight/Knight-ExecutionLogger.psm1

$Failed = [System.Collections.Generic.List[string]]::new()
$Count = 0
function Test-That([string]$Name, [bool]$Ok) {
    $script:Count += 1
    if (-not $Ok) { $script:Failed.Add($Name) }
}

$Dir = '/tmp/knight-selftest'
New-Item -ItemType Directory -Path $Dir -Force | Out-Null
$Guid = 'cccb070c-df86-4216-a5bc-9fb60c74e27c'
$Start = [datetime]::new(2026, 12, 5, 12, 0, 0, [System.DateTimeKind]::Utc)
$Stop = $Start.AddSeconds(1)

function Write-Row([string]$Path, $Result, [string]$RowGuid = $Guid) {
    Knight-ExecutionLogger\Write-ExecutionLog $Start $Stop 'T1082' 1 'name' $RowGuid 'sh' 'description' 'uname -a' $Path `
        'host-text' 'user-text' $Result $false
}

# One write, one row, the fixed keys, whole numbers, no text from the host.
$One = "$Dir/one.jsonl"
Write-Row $One ([pscustomobject]@{ ExitCode = 0; ProcessId = 4242 })
$Lines = @([System.IO.File]::ReadAllLines($One))
Test-That 'one write leaves exactly one row' ($Lines.Count -eq 1)
$Row = ConvertFrom-Json -InputObject $Lines[0] -AsHashtable
Test-That 'the row holds exactly the fixed keys' (
    (@($Row.Keys | Sort-Object) -join ',') -ceq 'exit_code,format,guid,process_id,started,stopped,technique')
Test-That 'the row says its format' ($Row['format'] -ceq 'knight-atomic-log/1')
Test-That 'the row keeps the exit code as a whole number' ($Row['exit_code'] -is [long] -and $Row['exit_code'] -eq 0)
Test-That 'the row keeps the process id as a whole number' ($Row['process_id'] -eq 4242)
Test-That 'the row keeps the times in UTC' ($Row['started'] -ceq '2026-12-05T12:00:00Z' -and $Row['stopped'] -ceq '2026-12-05T12:00:01Z')
Test-That 'the row holds no host text' (-not $Lines[0].Contains('host-text') -and -not $Lines[0].Contains('user-text') -and
    -not $Lines[0].Contains('uname'))
Test-That 'exit code 0 is outcome 0' ((Get-KnightTestOutcome $One 'T1082' $Guid) -eq 0)
Test-That 'another technique is outcome 5' ((Get-KnightTestOutcome $One 'T1083' $Guid) -eq 5)
Test-That 'another guid is outcome 5' ((Get-KnightTestOutcome $One 'T1082' '00000000-0000-0000-0000-000000000000') -eq 5)

$NonZero = "$Dir/nonzero.jsonl"
Write-Row $NonZero ([pscustomobject]@{ ExitCode = 1; ProcessId = 4243 })
Test-That 'a non-zero exit code is outcome 5' ((Get-KnightTestOutcome $NonZero 'T1082' $Guid) -eq 5)

Test-That 'no log is outcome 5' ((Get-KnightTestOutcome "$Dir/missing.jsonl" 'T1082' $Guid) -eq 5)

$Two = "$Dir/two.jsonl"
Write-Row $Two ([pscustomobject]@{ ExitCode = 0; ProcessId = 1 })
Write-Row $Two ([pscustomobject]@{ ExitCode = 0; ProcessId = 2 })
Test-That 'two writes leave two rows' (@([System.IO.File]::ReadAllLines($Two)).Count -eq 2)
Test-That 'two rows are outcome 5' ((Get-KnightTestOutcome $Two 'T1082' $Guid) -eq 5)

$Text = "$Dir/text.jsonl"
Write-Row $Text ([pscustomobject]@{ ExitCode = '0; rm -rf /'; ProcessId = 'x' })
$TextRow = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllLines($Text)[0]) -AsHashtable
Test-That 'a non-numeric exit code is kept as null' ($null -eq $TextRow['exit_code'] -and $null -eq $TextRow['process_id'])
Test-That 'a non-numeric exit code is outcome 5' ((Get-KnightTestOutcome $Text 'T1082' $Guid) -eq 5)

$NoReply = "$Dir/noreply.jsonl"
Write-Row $NoReply $null
Test-That 'no reply from the host is outcome 5' ((Get-KnightTestOutcome $NoReply 'T1082' $Guid) -eq 5)

# run.ps1: a trailing line feed on each argument is refused; the same arguments without it reach the session.
$Pwsh = '/opt/microsoft/powershell/7/pwsh'
function Invoke-Run([hashtable]$Change) {
    # The log path of the last run, for the checks below.
    $script:LastLog = $null
    $Arguments = [ordered]@{
        HostName = '10.0.0.9'; UserName = 'knight'; KeyFilePath = '/tmp/knight-selftest/key'
        KnownHostsPath = '/tmp/knight-selftest/known_hosts'; Technique = 'T1082'; TestGuid = $Guid
        ExecutionLogPath = "/tmp/knight-selftest/run-$([guid]::NewGuid().ToString('N')).jsonl"
    }
    foreach ($Key in $Change.Keys) { $Arguments[$Key] = $Change[$Key] }
    $script:LastLog = $Arguments['ExecutionLogPath']
    $Argv = @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', '/opt/knight/run.ps1')
    foreach ($Key in $Arguments.Keys) { $Argv += @("-$Key", $Arguments[$Key]) }
    & $Pwsh @Argv 2>$null | Out-Null
    return $LASTEXITCODE
}

$Clean = Invoke-Run @{}
Test-That 'the clean arguments pass every check and stop at the session (4)' ($Clean -eq 4)
Test-That 'the clean run made its log new and empty at the check' (
    (Test-Path -LiteralPath $LastLog -PathType Leaf) -and (Get-Item -LiteralPath $LastLog).Length -eq 0)
foreach ($Key in @('HostName', 'UserName', 'KeyFilePath', 'KnownHostsPath', 'Technique', 'TestGuid', 'ExecutionLogPath')) {
    $Value = @{
        HostName = '10.0.0.9'; UserName = 'knight'; KeyFilePath = '/tmp/knight-selftest/key'
        KnownHostsPath = '/tmp/knight-selftest/known_hosts'; Technique = 'T1082'; TestGuid = $Guid
        ExecutionLogPath = '/tmp/knight-selftest/lf.jsonl'
    }[$Key]
    Test-That "a trailing line feed on -$Key is refused (3)" ((Invoke-Run @{ $Key = "$Value`n" }) -eq 3)
}
Test-That 'an execution log path that exists is refused (3)' ((Invoke-Run @{ ExecutionLogPath = $One }) -eq 3)
Test-That 'a log path in a missing folder is refused (3)' (
    (Invoke-Run @{ ExecutionLogPath = '/tmp/knight-selftest/no-such-folder/x.jsonl' }) -eq 3)
Test-That 'a log path in a folder this user cannot write is refused (3)' (
    (Invoke-Run @{ ExecutionLogPath = '/opt/knight/x.jsonl' }) -eq 3)
Test-That 'a refused log path is not created' (-not (Test-Path -LiteralPath '/opt/knight/x.jsonl'))

# The build keeps no log: every file this test wrote is removed, and the folder is checked gone.
Remove-Item -LiteralPath $Dir -Recurse -Force
Test-That 'the self-test leaves no file behind' (-not (Test-Path -LiteralPath $Dir))

if ($Failed.Count -gt 0) {
    foreach ($Name in $Failed) { [Console]::Error.WriteLine("knight-selftest: failed: $Name") }
    exit 1
}
[Console]::Out.WriteLine("knight-selftest: ok, $Count checks")
exit 0
