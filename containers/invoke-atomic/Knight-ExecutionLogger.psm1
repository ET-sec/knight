# Knight's execution logger for Invoke-AtomicRedTeam.
# run.ps1 names it with -LoggingModule in place of the module's Default-ExecutionLogger, whose Write-ExecutionLog
# looks up an address with `ip`, which the image does not hold, so every real run raised and logged nothing.
#
# This logger writes one JSON line per test run from fixed fields and looks nothing up. It keeps no address, no host
# name and no user (the module reads those from the host, so they are target text), and no test name, description or
# command text. The technique and the guid come from the pinned technique file; the exit code and the process id come
# from the host's reply and are kept only as whole numbers, or null.
#
# A row: {"format":"knight-atomic-log/1","technique":"T1082","guid":"cccb070c-...","started":"2026-12-05T12:00:00Z",
#         "stopped":"2026-12-05T12:00:01Z","exit_code":0,"process_id":4242}

$Format = 'knight-atomic-log/1'
$Keys = @('format', 'technique', 'guid', 'started', 'stopped', 'exit_code', 'process_id')

function Start-ExecutionLog($startTime, $logPath, $targetHostname, $targetUser, $commandLine, $isWindows) {
}

function Stop-ExecutionLog($startTime, $logPath, $targetHostname, $targetUser, $isWindows) {
}

function ConvertTo-WholeOrNull($Value) {
    if ($null -eq $Value) { return $null }
    $Text = [string]$Value
    if ($Text -cnotmatch '\A-?[0-9]{1,10}\z') { return $null }
    $Parsed = 0
    if ([int]::TryParse($Text, [ref]$Parsed)) { return $Parsed }
    return $null
}

function ConvertTo-UtcText($Time) {
    return ([datetime]$Time).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture)
}

function Write-ExecutionLog($startTime, $stopTime, $technique, $testNum, $testName, $testGuid, $testExecutor,
        $testDescription, $command, $logPath, $targetHostname, $targetUser, $res, $isWindows) {
    $ExitCode = $null
    $ProcessId = $null
    if ($null -ne $res) {
        $ExitCode = ConvertTo-WholeOrNull $res.ExitCode
        $ProcessId = ConvertTo-WholeOrNull $res.ProcessId
    }
    $Row = [ordered]@{
        format     = $Format
        technique  = [string]$technique
        guid       = [string]$testGuid
        started    = ConvertTo-UtcText $startTime
        stopped    = ConvertTo-UtcText $stopTime
        exit_code  = $ExitCode
        process_id = $ProcessId
    }
    $Line = ConvertTo-Json -InputObject $Row -Compress
    [System.IO.File]::AppendAllText($logPath, $Line + "`n", [System.Text.UTF8Encoding]::new($false))
    # A command the module stopped at its time limit leaves an empty file beside the log, which run.ps1 reads as exit 7.
    # The row keeps its keys, since the harness's parser takes those alone. A reply that does not say is no word of it.
    if ($null -ne $res -and $res.IsTimeOut -is [bool] -and $res.IsTimeOut) { [System.IO.File]::WriteAllText("$logPath.late", '') }
}

# What run.ps1's exit code says of the test: 0 when the log holds exactly one row, of this logger's format, for this
# technique and guid, with the keys above and an exit code of 0; 5 otherwise, which covers a command that exited
# non-zero, a test the module skipped (its platform not listed: no row) and a log with anything else in it.
function Get-KnightTestOutcome([string]$LogPath, [string]$Technique, [string]$Guid) {
    if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) { return 5 }
    $Lines = @([System.IO.File]::ReadAllLines($LogPath) | Where-Object { $_ -ne '' })
    if ($Lines.Count -ne 1) { return 5 }
    try {
        $Row = ConvertFrom-Json -InputObject $Lines[0] -AsHashtable
    } catch {
        return 5
    }
    if ($null -eq $Row -or $Row -isnot [System.Collections.IDictionary]) { return 5 }
    if (@($Row.Keys | Sort-Object) -join ',' -cne (@($Keys | Sort-Object) -join ',')) { return 5 }
    if ($Row['format'] -cne $Format -or $Row['technique'] -cne $Technique -or $Row['guid'] -cne $Guid) { return 5 }
    $Code = $Row['exit_code']
    if (($Code -is [long] -or $Code -is [int]) -and $Code -eq 0) { return 0 }
    return 5
}

# What the test's cleanup did. Invoke-AtomicTest keeps the cleanup command's
# reply in its own variable $res and drops it: a command that exits non-zero, or that runs past its time limit,
# raises nothing. Right after that reply is set the module calls Invoke-ARTPostAtomicCleanupHook when there is one, so
# this puts one in the module's own scope, which adds the reply to the caller's list and does nothing else.
function Watch-KnightCleanup([System.Management.Automation.PSModuleInfo]$Module, [System.Collections.Generic.List[object]]$Into) {
    & $Module {
        param($Into)
        $script:KnightCleanups = $Into
        function script:Invoke-ARTPostAtomicCleanupHook($test, $inputArgs) {
            $script:KnightCleanups.Add((Get-Variable -Name res -Scope 1).Value)
        }
    } $Into
}

# 0 when exactly one cleanup replied, in its time and with the exit code 0; 6 otherwise: no reply, a reply that is a list,
# one past its time limit or that does not say, and any other exit code. The reply is the host's word.
function Get-KnightCleanupOutcome([System.Collections.Generic.List[object]]$Cleanups) {
    if ($null -eq $Cleanups -or $Cleanups.Count -ne 1) { return 6 }
    $Reply = $Cleanups[0]
    if ($null -eq $Reply -or $Reply -is [array]) { return 6 }
    if ($Reply.IsTimeOut -isnot [bool] -or $Reply.IsTimeOut) { return 6 }
    if ((ConvertTo-WholeOrNull $Reply.ExitCode) -ne 0) { return 6 }
    return 0
}

# Whether $Session is one remoting session that is open: not nothing, not a list, and not one still opening, closed or broken.
function Test-KnightSession($Session) {
    if ($Session -isnot [System.Management.Automation.Runspaces.PSSession]) { return $false }
    return [string]$Session.State -ceq 'Opened'
}

# Whether ssh refused the host's key, by ssh's own last line on it, which must stand alone: what ssh wrote while the session
# opened, as run.ps1 kept it. A line can still be on its way when the session has failed, so it is looked for over three
# seconds. ssh checks the key before the host can send a banner, so a host with another key cannot hide this; one that has
# the right key and prints the same words before it drops the session is named wrongly here, and still runs nothing.
function Test-KnightHostKeyRefused([System.IO.MemoryStream]$Heard) {
    for ($I = 0; $I -lt 30; $I++) {
        $Text = [System.Text.Encoding]::UTF8.GetString($Heard.ToArray(), 0, [int]$Heard.Position)
        if (@($Text.Split("`n") | ForEach-Object { $_.TrimEnd() }) -ccontains 'Host key verification failed.') { return $true }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

Export-ModuleMember -Function Start-ExecutionLog, Write-ExecutionLog, Stop-ExecutionLog, Get-KnightTestOutcome, Watch-KnightCleanup, Get-KnightCleanupOutcome, Test-KnightSession, Test-KnightHostKeyRefused
