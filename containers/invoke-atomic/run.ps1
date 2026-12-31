# The invoke-atomic image's one entry point.
#
# It runs one Atomic Red Team test from the baked allowlist on one host, over one PowerShell remoting session over SSH,
# then runs that test's cleanup whether or not the test ran, closes the session and exits. It installs nothing on the
# host, opens no listener, starts nothing meant to outlive the call (a command past its 120 seconds may still run there,
# since the module kills its child alone), never runs a test's prerequisite fetch (-GetPrereqs) and reaches no
# address but -HostName, on the one port -Port.
#
# The client key: the harness writes one frame on standard input,
# a 4-byte big-endian length and `<user name>:<key>`, the key an unencrypted Ed25519 private key in OpenSSH form in
# base64url (container.key_feed). It is read once, written owner-only to a folder of its own on the memory-backed /tmp,
# the only copy, overwritten and deleted once the session is open or has failed, and in the last `finally` too. It is decoded byte by byte with no string made of it and
# written through an unbuffered stream, so every buffer this script holds it in is one it zeroes. The session trusts one
# host key alone, -HostPublic, the base64 body of the host's ssh-ed25519 public key from the signed scope, written to a
# known hosts file of that folder; strict host key checking, batch mode, this identity alone, no agent and no forwarding
# of any kind, so the host, which runs attack tests, cannot use the key.
#
# Exit codes: 0 the test's command ran on the host and exited 0, and so did its cleanup's, in its time; 3 an
# argument or the key frame was refused before anything was reached; 4 the session could not be opened; 5 the test call
# raised an error, or the execution log does not hold exactly one row of this test whose exit code is 0 (the command
# exited non-zero), and its cleanup exited 0; 6 the cleanup call raised an error, or its command exited non-zero, ran
# past its time limit or never ran, whatever the test did, so a test the module skipped, as it does on a platform the
# test does not list, ends here too; 7 the test's command ran past its time limit, whatever the cleanup did, since the
# command may still be running on the host; 8 the session could not be opened because the host did not show the key
# -HostPublic names, by ssh's own word. Each call runs with -ErrorAction Stop, since the module reads the global
# preference and not this script's. The log is written by Knight-ExecutionLogger.psm1 beside this script, named with
# -LoggingModule: the module's default logger runs `ip`, which this image does not
# hold. Once the cleanup has run, the log is printed on standard output, which the harness parses (invoke_atomic_v1).
# Messages are fixed words and quote no argument, no part of the frame and no output from the host.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$HostName,
    [Parameter(Mandatory)][string]$Port,
    [Parameter(Mandatory)][string]$HostPublic,
    [Parameter(Mandatory)][string]$Technique,
    [Parameter(Mandatory)][string]$TestGuid
)
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Modules load from the image's own folder alone, never from HOME, which is /tmp and writable.
$env:PSModulePath = '/opt/microsoft/powershell/7/Modules'

$Atomics = '/opt/atomics'
$Allowlist = '/opt/knight/allowlist.yaml'
# The folder of this call's key, known hosts file and execution log, made owner-only on the memory-backed /tmp.
$Work = '/tmp/knight-atomic'
$KeyPath = "$Work/client"
$KnownHosts = "$Work/known_hosts"
$ExecutionLogPath = "$Work/execution.jsonl"
$FrameMin = 16
$FrameMax = 4096
# This script's own standard output and error, taken once, and the only two things it writes to.
$Out = [Console]::Out
$Err = [Console]::Error

function Stop-Refused([string]$Why) {
    $Err.WriteLine("invoke-atomic: refused: $Why")
    exit 3
}

# Fixed shapes, checked before anything is read or reached. No value may begin with a dash, so none reads as an option.
# Each pattern ends in \z, the true end of the string: in .NET, $ also matches before a final line feed.
$Name = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if ($HostName -cnotmatch "^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|$Name(?:\.$Name)*)\z") { Stop-Refused 'host name' }
if ($Port -cnotmatch '^[1-9][0-9]{0,4}\z' -or [int]$Port -gt 65535) { Stop-Refused 'port' }
if ($HostPublic -cnotmatch '^AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}\z') { Stop-Refused 'host public key' }
if ($Technique -cnotmatch '^T[0-9]{4}(?:\.[0-9]{3})?\z') { Stop-Refused 'technique' }
if ($TestGuid -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z') { Stop-Refused 'test guid' }

# The folder must not exist and must be made owner-only before anything is read from the frame or reaches a host. Test-
# Path also refuses a link, a dangling one included, which a later create could follow.
if (Test-Path -LiteralPath $Work) { Stop-Refused 'work folder exists' }
try {
    [void][System.IO.Directory]::CreateDirectory($Work, [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute')
} catch {
    Stop-Refused 'work folder cannot be made'
}

function Read-Exactly([System.IO.Stream]$From, [byte[]]$Into) {
    $Got = 0
    while ($Got -lt $Into.Length) {
        $Step = $From.Read($Into, $Got, $Into.Length - $Got)
        if ($Step -le 0) { return $false }
        $Got += $Step
    }
    return $true
}

# The key, decoded from the frame's base64url bytes after the colon into a new byte array with no string made of it, so
# each buffer this script holds the key in is one it zeroes; $null for a byte off the alphabet, a length no base64url
# text has, or leftover bits that are not zero.
function ConvertFrom-Base64UrlBytes([byte[]]$From, [int]$Start) {
    $Count = $From.Length - $Start
    if ($Count -lt 2 -or $Count % 4 -eq 1) { return $null }
    $Into = [byte[]]::new([int][Math]::Floor($Count * 3 / 4))
    $Acc = 0
    $Bits = 0
    $At = 0
    for ($I = $Start; $I -lt $From.Length; $I++) {
        $C = [int]$From[$I]
        if ($C -ge 0x41 -and $C -le 0x5A) { $V = $C - 0x41 }
        elseif ($C -ge 0x61 -and $C -le 0x7A) { $V = $C - 0x47 }
        elseif ($C -ge 0x30 -and $C -le 0x39) { $V = $C + 4 }
        elseif ($C -eq 0x2D) { $V = 62 }
        elseif ($C -eq 0x5F) { $V = 63 }
        else { [Array]::Clear($Into); return $null }
        $Acc = (($Acc -shl 6) -bor $V) -band 0xFFFF
        $Bits += 6
        if ($Bits -ge 8) {
            $Bits -= 8
            $Into[$At] = [byte](($Acc -shr $Bits) -band 0xFF)
            $At++
        }
    }
    $Left = $Acc -band ((1 -shl $Bits) - 1)
    $Acc = 0
    if ($Left -ne 0) { [Array]::Clear($Into); return $null }
    return ,$Into
}

# The key file, overwritten with zeros and then deleted, if it is there (the read of 1.3, L2 and note 7).
function Remove-KeyFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $Wipe = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write)
    try {
        $Zeros = [byte[]]::new($Wipe.Length)
        $Wipe.Write($Zeros, 0, $Zeros.Length)
        $Wipe.Flush($true)
    } finally {
        $Wipe.Dispose()
    }
    [System.IO.File]::Delete($Path)
}

$Frame = [byte[]]::new(0)
$Pem = [byte[]]::new(0)
$Code = 3
# Everything after the folder is made runs inside one try, whose finally zeroes the buffers and removes the folder with
# the key in it, on every path: a refusal, a failed session, a test or cleanup that raised, and a clean run.
try {
    # The frame: read once, its length held to the store's own bounds, and nothing after it.
    $In = [Console]::OpenStandardInput()
    $Head = [byte[]]::new(4)
    if (-not (Read-Exactly $In $Head)) { Stop-Refused 'key frame' }
    $Length = ([int]$Head[0] -shl 24) -bor ([int]$Head[1] -shl 16) -bor ([int]$Head[2] -shl 8) -bor [int]$Head[3]
    if ($Length -lt $FrameMin -or $Length -gt $FrameMax) { Stop-Refused 'key frame' }
    $Frame = [byte[]]::new($Length)
    if (-not (Read-Exactly $In $Frame)) { Stop-Refused 'key frame' }
    if ($In.ReadByte() -ne -1) { Stop-Refused 'key frame' }
    $Colon = [Array]::IndexOf($Frame, [byte]0x3A)
    if ($Colon -lt 1) { Stop-Refused 'key frame' }
    $User = [System.Text.Encoding]::ASCII.GetString($Frame, 0, $Colon)
    if ($User -cnotmatch '^[a-z_][a-z0-9_-]{0,31}\z' -or $User -ceq 'root') { Stop-Refused 'user name' }
    $Decoded = ConvertFrom-Base64UrlBytes $Frame ($Colon + 1)
    if ($null -eq $Decoded) { Stop-Refused 'key frame' }
    $Pem = $Decoded
    $Decoded = $null
    # The key file: created new and owner-only, the only copy, written once.
    $Options = [System.IO.FileStreamOptions]::new()
    $Options.Mode = [System.IO.FileMode]::CreateNew
    $Options.Access = [System.IO.FileAccess]::Write
    $Options.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'
    # No write buffer of the stream's own, which would hold a copy this script could not zero.
    $Options.BufferSize = 0
    $Stream = [System.IO.FileStream]::new($KeyPath, $Options)
    try { $Stream.Write($Pem, 0, $Pem.Length) } finally { $Stream.Dispose() }
    [System.IO.File]::WriteAllText($KnownHosts, "$(if ($Port -eq '22') { $HostName } else { "[$HostName]:$Port" }) ssh-ed25519 $HostPublic`n")
    # The execution log is made new and empty before anything reaches a host.
    [System.IO.File]::Open($ExecutionLogPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write).Dispose()
    [Array]::Clear($Frame)
    [Array]::Clear($Pem)

    # Strict mode holds this script's own checks above. It goes off before the modules load: Invoke-AtomicRedTeam
    # 2.3.0's Public/config.ps1 reads a variable before it sets it, and its import fails under strict mode.
    Set-StrictMode -Off

    # The test must be on the baked allowlist, technique and guid together, before a session is opened.
    Import-Module /opt/knight/Knight-YamlTable.psm1 *> $null
    $Listed = ConvertFrom-Yaml (Get-Content -Raw -LiteralPath $Allowlist)
    if ($Listed.format -cne 'knight-atomic-allowlist/1') { Stop-Refused 'allowlist format' }
    $Hits = @($Listed.tests | Where-Object { $_.technique -ceq $Technique -and $_.guid -ceq $TestGuid })
    if ($Hits.Count -ne 1) { Stop-Refused 'test not on the allowlist' }

    Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1 *> $null
    Import-Module /opt/knight/Knight-ExecutionLogger.psm1 *> $null
    # The module drops what the cleanup's command gave back, so Knight's hook keeps it here.
    $Cleanups = [System.Collections.Generic.List[object]]::new()
    Watch-KnightCleanup (Get-Module Invoke-AtomicRedTeam) $Cleanups
    # One identity, one trusted host key, no agent and no forwarding: the host runs attack tests.
    $Ssh = @{
        StrictHostKeyChecking = 'yes'; UserKnownHostsFile = $KnownHosts; GlobalKnownHostsFile = '/dev/null'
        BatchMode = 'yes'; IdentitiesOnly = 'yes'; IdentityAgent = 'none'; ForwardAgent = 'no'
        ForwardX11 = 'no'; ClearAllForwardings = 'yes'; PasswordAuthentication = 'no'; KbdInteractiveAuthentication = 'no'
    }
    # The console is shut to the host before a session opens, and stays shut. `*> $null` below does not reach two writers: PowerShell
    # prints each line ssh writes to its error stream on the console, and a host's PowerShell server can ask this side's console
    # to write a line. Either stood before the log on the first live run (2026-12-25), and a line shaped as the log's row
    # would have been read as one. What ssh says while the session opens is kept in 64 KiB here, for the host key's exit
    # alone, and printed nowhere; a host that sends more breaks its own session.
    $Heard = [System.IO.MemoryStream]::new([byte[]]::new(65536))
    $Ear = [System.IO.StreamWriter]::new($Heard, [System.Text.UTF8Encoding]::new($false))
    $Ear.AutoFlush = $true
    [Console]::SetError([System.IO.TextWriter]::Null)
    [Console]::SetOut($Ear)
    try {
        $Session = New-PSSession -HostName $HostName -Port ([int]$Port) -UserName $User -KeyFilePath $KeyPath -Options $Ssh
        # Handed no session, the module runs the test where this script runs, inside this container, and it would read as
        # done on the host. So anything but one open session ends here, as one that could not be opened.
        if (-not (Test-KnightSession $Session)) { throw 'no open session' }
    } catch {
        if (Test-KnightHostKeyRefused $Heard) {
            $Err.WriteLine('invoke-atomic: the host did not show the key the signed scope names')
            exit 8
        }
        $Err.WriteLine('invoke-atomic: the SSH session could not be opened')
        exit 4
    } finally {
        [Console]::SetOut([System.IO.TextWriter]::Null)
        # ssh has read the key once the session is open or has failed, so the file goes now, before anything the host
        # sends is read, and not after the test and its cleanup (the read of 1.3, L2); the last finally is the backstop.
        Remove-KeyFile $KeyPath
    }

    $Code = 0
    try {
        try {
            # Every stream of the module goes nowhere, and the console is shut above, so the
            # log printed below is the whole of standard output; -ErrorAction Stop still throws into the catch.
            Invoke-AtomicTest $Technique -TestGuids $TestGuid -Session $Session -PathToAtomicsFolder $Atomics `
                -LoggingModule Knight-ExecutionLogger -ExecutionLogPath $ExecutionLogPath -TimeoutSeconds 120 `
                -ErrorAction Stop *> $null
        } catch {
            $Err.WriteLine('invoke-atomic: the test failed')
            $Code = 5
        }
        try {
            $Outcome = Get-KnightTestOutcome $ExecutionLogPath $Technique $TestGuid
        } catch {
            $Outcome = 5
        }
        if ($Code -eq 0 -and $Outcome -ne 0) {
            $Err.WriteLine('invoke-atomic: the test did not run or its command exited non-zero')
            $Code = 5
        }
        try {
            Invoke-AtomicTest $Technique -TestGuids $TestGuid -Session $Session -PathToAtomicsFolder $Atomics -Cleanup `
                -NoExecutionLog -TimeoutSeconds 120 -ErrorAction Stop *> $null
        } catch {
            $Err.WriteLine('invoke-atomic: the cleanup failed')
            $Code = 6
        }
        try {
            $Clean = Get-KnightCleanupOutcome $Cleanups
        } catch {
            $Clean = 6
        }
        if ($Code -ne 6 -and $Clean -ne 0) {
            $Err.WriteLine('invoke-atomic: the cleanup did not run, exited non-zero or ran past its time limit')
            $Code = 6
        }
        # Said last, over 5 and 6: the module kills its own child alone, so what the test started may still run, and the
        # cleanup ran beside it, whatever it replied.
        if (Test-Path -LiteralPath "$ExecutionLogPath.late") {
            $Err.WriteLine('invoke-atomic: the test ran past its time limit')
            $Code = 7
        }
    } finally {
        # A failure to close the session must not replace the code the test or the cleanup set.
        try {
            Remove-PSSession -Session $Session *> $null
        } catch {
            $Err.WriteLine('invoke-atomic: the session could not be closed')
        }
    }
    # The execution log, once the cleanup has run, is the call's standard output.
    $Out.Write([System.IO.File]::ReadAllText($ExecutionLogPath))
} finally {
    [Array]::Clear($Frame)
    [Array]::Clear($Pem)
    # The key file goes first, then the folder with the known hosts file and the log; a failure here is said, and the
    # code the run set stands.
    try {
        Remove-KeyFile $KeyPath
        Remove-Item -LiteralPath $Work -Recurse -Force
    } catch {
        $Err.WriteLine('invoke-atomic: the work folder could not be removed')
    }
}
exit $Code
