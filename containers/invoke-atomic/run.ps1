# The invoke-atomic image's one entry point.
#
# It runs one Atomic Red Team test from the baked allowlist on one host, over one PowerShell remoting session over SSH,
# then runs that test's cleanup whether or not the test ran, closes the session and exits. It installs nothing on the
# host, opens no listener, leaves nothing running, never runs a test's prerequisite fetch (-GetPrereqs) and reaches no
# address but -HostName. The host key must already be in -KnownHostsPath: an unknown key ends the call.
#
# Exit codes: 0 the test's command ran on the host and exited 0, and the cleanup call returned with no error; 3 an
# argument was refused before anything was read or reached; 4 the session could not be opened; 5 the test call raised an
# error, or the execution log does not hold exactly one row of this test whose exit code is 0 (the command exited
# non-zero, or the module skipped the test, as it does on a platform the test does not list); 6 the cleanup call raised
# an error (also after a failed test). Each call runs with -ErrorAction Stop, since the module reads the global
# preference and not this script's. The log is written by Knight-ExecutionLogger.psm1 beside this script, named with
# -LoggingModule: the module's default logger runs `ip`, which this image does not
# hold. Messages are fixed words and quote no argument and no output from the host.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostName,
    [Parameter(Mandatory)][string]$UserName,
    [Parameter(Mandatory)][string]$KeyFilePath,
    [Parameter(Mandatory)][string]$KnownHostsPath,
    [Parameter(Mandatory)][string]$Technique,
    [Parameter(Mandatory)][string]$TestGuid,
    [Parameter(Mandatory)][string]$ExecutionLogPath
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Modules load from the image's own folder alone, never from HOME, which is /tmp and writable.
$env:PSModulePath = '/opt/microsoft/powershell/7/Modules'

$Atomics = '/opt/atomics'
$Allowlist = '/opt/knight/allowlist.yaml'

function Stop-Refused([string]$Why) {
    [Console]::Error.WriteLine("invoke-atomic: refused: $Why")
    exit 3
}

# Fixed shapes, checked before anything is read or reached. No value may begin with a dash, so none reads as an option.
# Each pattern ends in \z, the true end of the string: in .NET, $ also matches before a final line feed.
$Name = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if ($HostName -cnotmatch "^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|$Name(?:\.$Name)*)\z") { Stop-Refused 'host name' }
if ($UserName -cnotmatch '^[a-z_][a-z0-9_-]{0,31}\z') { Stop-Refused 'user name' }
foreach ($Path in @($KeyFilePath, $KnownHostsPath, $ExecutionLogPath)) {
    if ($Path -cnotmatch '^/[A-Za-z0-9._/-]{1,255}\z' -or $Path.Contains('..')) { Stop-Refused 'path' }
}
if ($Technique -cnotmatch '^T[0-9]{4}(?:\.[0-9]{3})?\z') { Stop-Refused 'technique' }
if ($TestGuid -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z') { Stop-Refused 'test guid' }

# The execution log must not exist and must be creatable before anything reaches a host: the file is made new and empty
# here, so a folder that is missing or that this user cannot write is refused now, not after the test ran on the host
# with no row able to be written. Test-Path also refuses a folder or a
# link, a dangling one included, which CreateNew could follow.
if (Test-Path -LiteralPath $ExecutionLogPath) { Stop-Refused 'log path exists' }
try {
    [System.IO.File]::Open($ExecutionLogPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()
} catch {
    Stop-Refused 'log path cannot be created'
}

# Strict mode holds this script's own checks above. It goes off before the modules load: Invoke-AtomicRedTeam 2.3.0's
# Public/config.ps1 reads a variable before it sets it, and its import fails under strict mode.
Set-StrictMode -Off

# The test must be on the baked allowlist, technique and guid together, before a session is opened.
Import-Module /opt/microsoft/powershell/7/Modules/powershell-yaml/0.4.12/powershell-yaml.psd1
$Listed = ConvertFrom-Yaml (Get-Content -Raw -LiteralPath $Allowlist)
if ($Listed.format -cne 'knight-atomic-allowlist/1') { Stop-Refused 'allowlist format' }
$Hits = @($Listed.tests | Where-Object { $_.technique -ceq $Technique -and $_.guid -ceq $TestGuid })
if ($Hits.Count -ne 1) { Stop-Refused 'test not on the allowlist' }

Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1
Import-Module /opt/knight/Knight-ExecutionLogger.psm1
$Ssh = @{ StrictHostKeyChecking = 'yes'; UserKnownHostsFile = $KnownHostsPath; BatchMode = 'yes' }
try {
    $Session = New-PSSession -HostName $HostName -UserName $UserName -KeyFilePath $KeyFilePath -Options $Ssh
} catch {
    [Console]::Error.WriteLine('invoke-atomic: the SSH session could not be opened')
    exit 4
}

$Code = 0
try {
    try {
        Invoke-AtomicTest $Technique -TestGuids $TestGuid -Session $Session -PathToAtomicsFolder $Atomics `
            -LoggingModule Knight-ExecutionLogger -ExecutionLogPath $ExecutionLogPath -TimeoutSeconds 120 `
            -ErrorAction Stop
    } catch {
        [Console]::Error.WriteLine('invoke-atomic: the test failed')
        $Code = 5
    }
    try {
        $Outcome = Get-KnightTestOutcome $ExecutionLogPath $Technique $TestGuid
    } catch {
        $Outcome = 5
    }
    if ($Code -eq 0 -and $Outcome -ne 0) {
        [Console]::Error.WriteLine('invoke-atomic: the test did not run or its command exited non-zero')
        $Code = 5
    }
    try {
        Invoke-AtomicTest $Technique -TestGuids $TestGuid -Session $Session -PathToAtomicsFolder $Atomics -Cleanup `
            -NoExecutionLog -TimeoutSeconds 120 -ErrorAction Stop
    } catch {
        [Console]::Error.WriteLine('invoke-atomic: the cleanup failed')
        $Code = 6
    }
} finally {
    # A failure to close the session must not replace the code the test or the cleanup set.
    try {
        Remove-PSSession -Session $Session
    } catch {
        [Console]::Error.WriteLine('invoke-atomic: the session could not be closed')
    }
}
exit $Code
