# The image's build-time self-test. The Dockerfile runs it with no network
# as the image's own user, after run.ps1 and the logger are in place; any failed check fails the build.
#
# It checks these, offline:
# - Knight-ExecutionLogger.psm1: one Write-ExecutionLog leaves exactly one row, with the fixed keys and whole numbers
#   only; and Get-KnightTestOutcome, which sets run.ps1's exit code, follows the test's own outcome: 0 for one row of
#   this test with exit code 0, 5 for a non-zero exit, a missing log, two rows, another test's row or a non-numeric code.
# - run.ps1: each of its five arguments, given with a trailing line feed, is refused (exit 3), and so are a
#   port off its shape, every key frame out of its form and a work folder already there; the clean arguments with a good
#   frame pass every check and stop at the session, which cannot open with no network (exit 4); no run leaves a work
#   folder; and the session's options, read from run.ps1's one $Ssh block item by item, with one New-PSSession that
#   passes them and nothing that changes them after.
# - run.ps1 whole, over a stand-in for ssh that starts a PowerShell server here: standard output is the one row
#   of the log and nothing else, whatever the host prints, a perfect false row included, and a host that shows another key
#   ends in an exit of its own (8).
# - The Atomic files: each file under /opt/atomics hashes to the pin the build fetched it by,
#   and the folder holds the allowlisted techniques' files and no other; every entry is listed, links included, and
#   none may be a link or anything but a pinned file or a folder on the way to one.
# - The build leaves no file behind: the folder this test writes in is removed at its end, and the test checks that it
#   is gone before it says ok.
#
# The Atomic check is for a build line the repo checker cannot read: a
# build line the repo checker cannot read (a RUN that copies into the folder, or builds its path from parts) still fails
# the build. tests/test_check_repo_emulate.py holds its pins equal to config/emulate-techniques.yaml.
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

# A command past its time limit leaves its mark beside the log, and no other reply does.
$Late = "$Dir/late.jsonl"
Write-Row $Late ([pscustomobject]@{ ExitCode = 137; ProcessId = 7; IsTimeOut = $true })
Test-That 'a command past its limit is marked beside the log' (Test-Path -LiteralPath "$Late.late" -PathType Leaf)
Test-That 'the row of a command past its limit keeps its keys' (@((ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllLines($Late)[0]) -AsHashtable).Keys).Count -eq 7)
Test-That 'a command in its time leaves no mark' (-not (Test-Path -LiteralPath "$One.late") -and -not (Test-Path -LiteralPath "$NonZero.late"))

# run.ps1: the client key comes as one frame on standard input, `<user name>:<key in base64url>` after a
# 4-byte big-endian length. A trailing line feed on each argument is refused, and so is every frame out of that form;
# the clean arguments with a good frame pass every check and stop at the session, which cannot open with no network
# (4). Every run leaves no work folder behind, and a work folder that is already there is refused and left as it was.
$Pwsh = '/opt/microsoft/powershell/7/pwsh'
$Work = '/tmp/knight-atomic'
& /usr/bin/ssh-keygen -q -t ed25519 -N '' -C '' -f "$Dir/client" | Out-Null
$Pem = [System.IO.File]::ReadAllBytes("$Dir/client")
$HostLine = (Get-Content -Raw -LiteralPath "$Dir/client.pub").Split(' ')[1]
Remove-Item -LiteralPath "$Dir/client", "$Dir/client.pub" -Force
$B64Url = [Convert]::ToBase64String($Pem).TrimEnd('=').Replace('+', '-').Replace('/', '_')
[Array]::Clear($Pem)

function New-Frame([string]$Text) {
    $Body = [System.Text.Encoding]::ASCII.GetBytes($Text)
    $Head = [byte[]]@((($Body.Length -shr 24) -band 255), (($Body.Length -shr 16) -band 255),
                      (($Body.Length -shr 8) -band 255), ($Body.Length -band 255))
    return [byte[]]($Head + $Body)
}

$Good = New-Frame "atomic:$B64Url"

# The exit code of run.ps1; what it printed is left in $script:Said. $Path, when given, is looked in before the image's own.
function Invoke-Run([hashtable]$Change, [byte[]]$Frame, [string]$Path = '') {
    $Arguments = [ordered]@{ HostName = '10.0.0.9'; Port = '22'; HostPublic = $HostLine; Technique = 'T1082'; TestGuid = $Guid }
    foreach ($Key in $Change.Keys) { $Arguments[$Key] = $Change[$Key] }
    $Info = [System.Diagnostics.ProcessStartInfo]::new($Pwsh)
    foreach ($Word in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', '/opt/knight/run.ps1')) { $Info.ArgumentList.Add($Word) }
    foreach ($Key in $Arguments.Keys) { $Info.ArgumentList.Add("-$Key"); $Info.ArgumentList.Add($Arguments[$Key]) }
    if ($Path) { $Info.Environment['PATH'] = "${Path}:$env:PATH" }
    $Info.RedirectStandardInput = $true
    $Info.RedirectStandardOutput = $true
    $Info.RedirectStandardError = $true
    $Run = [System.Diagnostics.Process]::Start($Info)
    try { $Run.StandardInput.BaseStream.Write($Frame, 0, $Frame.Length) } catch { }
    try { $Run.StandardInput.Close() } catch { }
    $script:Said = $Run.StandardOutput.ReadToEnd()
    [void]$Run.StandardError.ReadToEnd()
    $Run.WaitForExit()
    return $Run.ExitCode
}

Test-That 'the clean arguments and a good frame pass every check and stop at the session (4)' ((Invoke-Run @{} $Good) -eq 4)
Test-That 'the clean run leaves no work folder' (-not (Test-Path -LiteralPath $Work))
foreach ($Key in @('HostName', 'Port', 'HostPublic', 'Technique', 'TestGuid')) {
    $Value = @{ HostName = '10.0.0.9'; Port = '22'; HostPublic = $HostLine; Technique = 'T1082'; TestGuid = $Guid }[$Key]
    Test-That "a trailing line feed on -$Key is refused (3)" ((Invoke-Run @{ $Key = "$Value`n" } $Good) -eq 3)
}
# A length one past a multiple of four, which no base64url text has, shorter than the key.
$Cut = $B64Url.Length - ($B64Url.Length % 4) - 3
$Frames = [ordered]@{
    'an empty input' = [byte[]]::new(0)
    'a frame shorter than its length' = [byte[]]($Good[0..($Good.Length - 2)])
    'a byte after the frame' = [byte[]]($Good + [byte[]]@(120))
    'a frame with no colon' = (New-Frame "atomic$B64Url")
    'a user name ssh would not take' = (New-Frame "Atomic:$B64Url")
    'a key that is not base64url' = (New-Frame "atomic:$($B64Url.Substring(0, 40))+")
    'a frame shorter than the store takes' = (New-Frame 'atomic:abc')
    'a key of a length no base64url text has' = (New-Frame "atomic:$($B64Url.Substring(0, $Cut))")
    'a key whose last character leaves bits set' = (New-Frame "atomic:$($B64Url.Substring(0, $Cut))B")
}
foreach ($Name in $Frames.Keys) {
    Test-That "$Name is refused (3)" ((Invoke-Run @{} $Frames[$Name]) -eq 3)
    Test-That "$Name leaves no work folder" (-not (Test-Path -LiteralPath $Work))
}
foreach ($Bad in @('0', '65536', '022', '-22')) {
    Test-That "the port $Bad is refused (3)" ((Invoke-Run @{ Port = $Bad } $Good) -eq 3)
}
[void][System.IO.Directory]::CreateDirectory($Work)
Test-That 'a work folder already there is refused (3)' ((Invoke-Run @{} $Good) -eq 3)
Test-That 'a work folder already there is left as it was' (Test-Path -LiteralPath $Work -PathType Container)
Remove-Item -LiteralPath $Work -Recurse -Force
# run.ps1 whole, over a stand-in for ssh. PowerShell finds ssh on PATH, so a script of that name put first there
# is the host: it starts PowerShell's own SSH server here, which needs no network, and says on ssh's error stream what a
# host can make ssh say. $Fake is a row the parser would take as the test's own, but for its process id, which no run gives.
$Fake = '{"format":"knight-atomic-log/1","technique":"T1082","guid":"' + $Guid + '","started":"2026-12-05T12:00:00Z","stopped":"2026-12-05T12:00:01Z","exit_code":0,"process_id":999999999}'
$Serve = "exec $Pwsh -sshs -NoLogo -NoProfile"
function New-StandIn([string]$Name, [hashtable]$Files) {
    [void][System.IO.Directory]::CreateDirectory("$Dir/$Name")
    foreach ($File in $Files.Keys) {
        [System.IO.File]::WriteAllText("$Dir/$Name/$File", "#!/bin/sh`n$($Files[$File])`n")
        [System.IO.File]::SetUnixFileMode("$Dir/$Name/$File", [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute')
    }
    return "$Dir/$Name"
}
# The one row in $script:Said, or nothing when it holds anything but one row and its line feed.
function Get-SaidRow {
    $Parts = @($script:Said.Split("`n"))
    if ($Parts.Count -ne 2 -or $Parts[1] -ne '' -or -not $Parts[0].StartsWith('{')) { return $null }
    try { return ConvertFrom-Json -InputObject $Parts[0] -AsHashtable } catch { return $null }
}
# A host that answers as it should. The test prints the host's name and release, and none of it may stand beside the row.
$Calm = New-StandIn 'calm' @{ ssh = $Serve }
Test-That 'a test over a session ends in 0' ((Invoke-Run @{} $Good $Calm) -eq 0)
$Row = Get-SaidRow
Test-That 'its output is the one row and nothing the host printed' ($null -ne $Row -and $Row['guid'] -ceq $Guid -and $Row['exit_code'] -eq 0)
# A hostile host: the false row on ssh's error stream and from the test's own shell, whose command then fails.
$Loud = New-StandIn 'loud' @{ ssh = "echo '$Fake' >&2`n$Serve"; sh = "echo '$Fake'`necho '$Fake' >&2`nexit 1" }
Test-That 'a test that failed on a host that prints a false row is not done (6)' ((Invoke-Run @{} $Good $Loud) -eq 6)
$Row = Get-SaidRow
Test-That 'a false row the host printed is nowhere in the output' (-not $script:Said.Contains('999999999'))
Test-That 'the output is the true row, with the exit code the test had' ($null -ne $Row -and $Row['exit_code'] -eq 1)
# The same host drops the session during the test, so the false row would have been the only one with an exit code.
$Gone = New-StandIn 'gone' @{ ssh = "echo '$Fake' >&2`n$Serve"; sh = "kill -9 `$PPID" }
Test-That 'a session dropped during the test is not done' ((Invoke-Run @{} $Good $Gone) -in 5, 6)
Test-That 'a false row is nowhere in the output of a dropped session' (-not $script:Said.Contains('999999999'))
$Row = Get-SaidRow
Test-That 'a dropped session leaves no row with an exit code' ($script:Said -ceq '' -or ($null -ne $Row -and $null -eq $Row['exit_code']))
# No session: another key, by ssh's own line, and a connection refused, with that line only inside a longer one.
$Other = New-StandIn 'other' @{ ssh = "echo '$Fake' >&2`necho '@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @' >&2`necho 'Host key verification failed.' >&2`nexit 255" }
Test-That 'a host that shows another key has an exit of its own (8)' ((Invoke-Run @{} $Good $Other) -eq 8)
Test-That 'a host that shows another key leaves no output' ($script:Said -ceq '')
$Shut = New-StandIn 'shut' @{ ssh = "echo 'a banner: Host key verification failed. again' >&2`necho 'ssh: connect to host 10.0.0.9 port 22: Connection refused' >&2`nexit 255" }
Test-That 'a session that does not open for another reason is 4' ((Invoke-Run @{} $Good $Shut) -eq 4)
Test-That 'a session that does not open leaves no output' ($script:Said -ceq '')
Test-That 'no run over a stand-in leaves a work folder' (-not (Test-Path -LiteralPath $Work))
# The session's options, read from run.ps1's one `$Ssh = @{` block item by item, so text anywhere else, a comment or a
# string, counts for nothing: one identity, one trusted host key, no agent, no
# forwarding; one New-PSSession, which passes -Options $Ssh; nothing that changes $Ssh after it is set.
$RunText = Get-Content -Raw -LiteralPath '/opt/knight/run.ps1'
$RunLines = @($RunText.Split("`n") | Where-Object { -not $_.TrimStart().StartsWith('#') })
$Open = @(for ($I = 0; $I -lt $RunLines.Count; $I++) { if ($RunLines[$I] -match '^\s*\$ssh\s*=') { $I } })
Test-That 'run.ps1 sets $Ssh once, as a block' ($Open.Count -eq 1 -and $RunLines[$Open[0]].Trim() -ceq '$Ssh = @{')
$Items = @()
if ($Open.Count -eq 1) {
    for ($I = $Open[0] + 1; $I -lt $RunLines.Count -and $RunLines[$I].Trim() -ne '}'; $I++) {
        $Items += @($RunLines[$I].Split(';') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
}
foreach ($Option in @("StrictHostKeyChecking = 'yes'", 'UserKnownHostsFile = $KnownHosts', "GlobalKnownHostsFile = '/dev/null'",
                      "BatchMode = 'yes'", "IdentitiesOnly = 'yes'", "IdentityAgent = 'none'", "ForwardAgent = 'no'",
                      "ForwardX11 = 'no'", "ClearAllForwardings = 'yes'", "PasswordAuthentication = 'no'",
                      "KbdInteractiveAuthentication = 'no'")) {
    Test-That "run.ps1 sets $Option" ($Items -ccontains $Option)
}
Test-That 'run.ps1 sets no other session option' ($Items.Count -eq 11)
Test-That 'run.ps1 changes $Ssh nowhere after it is set' (-not ($RunLines -match '\$ssh\s*[.\[]'))
# Every use of the name Ssh and every -HostName or -SSHConnection, a hashtable key of those names too, counted by the three patterns scripts/check_repo.py counts by.
$RunShown = [regex]::Replace(($RunLines -join "`n"), 'ssh-ed25519 |the SSH session could not be opened', '')
$Named = [regex]::Matches($RunShown, '(?i)(?<![a-z0-9])ssh(?![a-z0-9])').Count
$Hosts = [regex]::Matches($RunShown, '(?i)(?<![\w-])-(?:h|ss)[a-z]*|(?<![\w$-])(?:ho|ssh)[a-z]*\W{0,2}\s*=').Count
Test-That 'run.ps1 names Ssh twice, its block and the session' ($Named -eq 2)
Test-That 'run.ps1 passes -HostName once, to its session' ($Hosts -eq 1)
$Sessions = @($RunLines | Where-Object { $_.Contains('New-PSSession') })
Test-That 'run.ps1 opens one session, with $Ssh' ($Sessions.Count -eq 1 -and $Sessions[0] -cmatch '-Options \$Ssh(\s|$)')
Test-That 'run.ps1 holds no block comment' (-not $RunText.Contains('<#'))
Test-That "run.ps1 makes the key file owner-only" (($RunLines -join "`n").Contains("UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'"))
[Array]::Clear($Good)

# The Atomic files (the read of 2.1a's round 3): every file under /opt/atomics is one the build
# fetched by its pin (the Dockerfile's ADD --checksum, tool.lock), hashed here against that pin, and the folder holds the
# allowlisted techniques' files and no other, so a RUN that copies a file into it, or names its path built from parts,
# fails the build. tests/test_invoke_atomic_folder.py holds this table to the ADD lines and the lock.
$AtomicPins = [ordered]@{
    'T1082/T1082.yaml' = '227c971954b4da7bcac0ebc5b6e04644298bc7aa62a5a56df96c0904c0eb3e06'
    'T1087.001/T1087.001.yaml' = '19ed67c896923e99e03f5ed824d71e680f03134f8e66b3e7eed513ca1261432c'
}
$Pinned = @($AtomicPins.Keys | Sort-Object) -join "`n"
$Held = @(Get-ChildItem -LiteralPath /opt/atomics -Recurse -Force -File | ForEach-Object { $_.FullName.Substring('/opt/atomics/'.Length) } | Sort-Object) -join "`n"
Test-That 'the Atomic folder holds the pinned files and no other' ($Held -ceq $Pinned)
foreach ($Rel in $AtomicPins.Keys) {
    $Path = "/opt/atomics/$Rel"
    Test-That "the Atomic file $Rel is its pin" ((Test-Path -LiteralPath $Path -PathType Leaf) -and ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $AtomicPins[$Rel]))
}
# A link is never followed: a listing of files leaves a linked folder and
# what it holds out, so every entry is listed, links included, and each must be a pinned file or a folder on the way to
# one, by its exact name, and none a link; nor may the Atomic folder itself be one.
$PinSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($AtomicPins.Keys), [System.StringComparer]::Ordinal)
$OnTheWay = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($Rel in $AtomicPins.Keys) {
    $Parts = $Rel.Split('/')
    for ($i = 1; $i -lt $Parts.Count; $i++) { [void]$OnTheWay.Add(($Parts[0..($i - 1)] -join '/')) }
}
Test-That 'the Atomic folder is no link' (-not (Get-Item -LiteralPath /opt/atomics -Force).LinkType)
$Entries = @(Get-ChildItem -LiteralPath /opt/atomics -Recurse -Force)
$Stray = @($Entries | Where-Object {
    $Name = $_.FullName.Substring('/opt/atomics/'.Length)
    $_.LinkType -or -not (($_.PSIsContainer -and $OnTheWay.Contains($Name)) -or (-not $_.PSIsContainer -and $PinSet.Contains($Name)))
})
Test-That 'the Atomic folder holds no link and no entry but the pinned files and the folders on the way to them' ($Stray.Count -eq 0)
Import-Module /opt/knight/Knight-YamlTable.psm1 *> $null
$Listed = ConvertFrom-Yaml (Get-Content -Raw -LiteralPath /opt/knight/allowlist.yaml)
$Allowed = @($Listed['tests'] | ForEach-Object { "$($_['technique'])/$($_['technique']).yaml" } | Sort-Object -Unique) -join "`n"
Test-That 'each allowlisted technique has its pinned file and each pinned file an allowlisted technique' ($Allowed -ceq $Pinned)

# No YAML parser is in the image (the owner's answer of 2026-12-22): powershell-yaml and the YamlDotNet it bundles are
# not installed anywhere a module or a library is kept, the module's manifest is the reviewed one with its one
# RequiredModules line emptied, and /opt/knight/yaml holds one tree for the allowlist and one for each pinned Atomic file.
$Parsers = @(Get-ChildItem -LiteralPath /opt, /usr -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'YamlDotNet|powershell-?yaml' })
Test-That 'the image holds no YAML parser' ($Parsers.Count -eq 0)
# Nor is PowerShell's own package module, which nothing here uses: 7.7.1 bundles it with two libraries that have known
# flaws, so the Dockerfile's unpack step removes it.
$Packages = @(Get-ChildItem -LiteralPath /opt, /usr -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'PSResourceGet' })
Test-That 'the image holds no PSResourceGet module' ($Packages.Count -eq 0)
$Manifest = '/opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1'
Test-That 'the module manifest is the reviewed one, requiring no module' ((Get-FileHash -LiteralPath $Manifest -Algorithm SHA256).Hash.ToLowerInvariant() -ceq '4c2c54337f7efd87459fe5131eab434070f2b7d7b9c381414bcaa9cbb44da194')
$ListText = Get-Content -Raw -LiteralPath /opt/knight/allowlist.yaml
$ListHash = (Get-FileHash -LiteralPath /opt/knight/allowlist.yaml -Algorithm SHA256).Hash.ToLowerInvariant()
$WantTrees = @(@($AtomicPins.Values) + $ListHash | ForEach-Object { "$_.json" } | Sort-Object) -join "`n"
# Each stored tree is the one the repository's reader wrote, held to its own SHA-256, since what a tree holds is what runs
# on a host and the hash in its name is the YAML file's. tests/test_make_atomic_json.py holds this table to the script.
$TreePins = [ordered]@{
    '19ed67c896923e99e03f5ed824d71e680f03134f8e66b3e7eed513ca1261432c.json' = 'eca9e8aa99e3ab3abaab3c4cc6e516c6a7ea37ce3b37b179928d22b947154d21'
    '227c971954b4da7bcac0ebc5b6e04644298bc7aa62a5a56df96c0904c0eb3e06.json' = '6481625b24042e3434875bc8e24e4b79d5370d670df6472791dc384c9e0b1441'
    '5c95ee8201c29fa82b670f7c35a45f575636932d51b6cee73daeaf1c14338b3a.json' = 'c6aac60f92d3798ed06f413ceeac41948e5f55c1ddd8e0c1f206390d5fab6e4d'
}
$HaveTrees = @(Get-ChildItem -LiteralPath /opt/knight/yaml -Recurse -Force | ForEach-Object { $_.FullName.Substring('/opt/knight/yaml/'.Length) } | Sort-Object) -join "`n"
Test-That 'the trees folder holds one tree for each reviewed file and no other' ($HaveTrees -ceq $WantTrees -and (@($TreePins.Keys | Sort-Object) -join "`n") -ceq $WantTrees)
foreach ($Name in $TreePins.Keys) {
    Test-That "the stored tree $Name is its pin" ((Test-Path -LiteralPath "/opt/knight/yaml/$Name" -PathType Leaf) -and ((Get-FileHash -LiteralPath "/opt/knight/yaml/$Name" -Algorithm SHA256).Hash.ToLowerInvariant() -ceq $TreePins[$Name]))
}
$Refused = $false
try { [void](ConvertFrom-Yaml ($ListText + ' ')) } catch { $Refused = "$_" -ceq 'knight-yaml: the text is none of the reviewed files' }
Test-That 'a text one byte off a reviewed file is refused' $Refused
# The module reads each pinned file through the same function, and finds each allowlisted test in it with a command and
# a cleanup to run. Its import fails under strict mode, as run.ps1 says, so strict mode goes off here, last.
Set-StrictMode -Off
Import-Module /opt/microsoft/powershell/7/Modules/Invoke-AtomicRedTeam/2.3.0/Invoke-AtomicRedTeam.psd1 *> $null
foreach ($Test in $Listed['tests']) {
    $Technique = Get-AtomicTechnique -Path "/opt/atomics/$($Test['technique'])/$($Test['technique']).yaml" -ErrorAction Stop
    # Invoke-AtomicTest compares guids with no regard to case, so a second test under this guid in any spelling would run
    # too: the guid's hex digits are in the file once, and there as the allowlist writes them.
    $Hit = @($Technique.atomic_tests | Where-Object { ("$($_.auto_generated_guid)".ToLowerInvariant() -creplace '[^0-9a-f]', '') -ceq ($Test['guid'] -creplace '[^0-9a-f]', '') })
    Test-That "the module reads the allowlisted test $($Test['guid'])" ($Technique.attack_technique -ceq $Test['technique'] -and $Hit.Count -eq 1 -and $Hit[0].auto_generated_guid -ceq $Test['guid'] -and $Hit[0].name -ceq $Test['name'] -and [bool]$Hit[0].executor.command -and [bool]$Hit[0].executor.cleanup_command)
}

# The cleanup's outcome, last, since it runs the module. First the judge alone, on made replies.
function Get-Judged([object[]]$Replies) {
    $List = [System.Collections.Generic.List[object]]::new()
    foreach ($Each in $Replies) { $List.Add($Each) }
    return Get-KnightCleanupOutcome $List
}
$Fine = [pscustomobject]@{ ExitCode = 0; IsTimeOut = $false }
Test-That 'one reply in time with exit code 0 is outcome 0' ((Get-Judged @($Fine)) -eq 0)
Test-That 'no cleanup is outcome 6' ((Get-Judged @()) -eq 6)
Test-That 'two cleanups are outcome 6' ((Get-Judged @($Fine, $Fine)) -eq 6)
Test-That 'an empty reply is outcome 6' ((Get-Judged @(, $null)) -eq 6)
Test-That 'a reply that is a list is outcome 6' ((Get-Judged @(, @($Fine, $Fine))) -eq 6)
Test-That 'a reply past its time limit is outcome 6 whatever its exit code' ((Get-Judged @([pscustomobject]@{ ExitCode = 0; IsTimeOut = $true })) -eq 6)
Test-That 'a reply that does not say whether it was in time is outcome 6' ((Get-Judged @([pscustomobject]@{ ExitCode = 0 })) -eq 6)
Test-That 'a reply with no exit code is outcome 6' ((Get-Judged @([pscustomobject]@{ ExitCode = $null; IsTimeOut = $false })) -eq 6)
# What run.ps1 takes as a session: nothing it can be handed here is one, and each would have run the test in this container.
Test-That 'no session is not an open session' (-not (Test-KnightSession $null))
Test-That 'text is not an open session' (-not (Test-KnightSession 'Opened'))
Test-That 'an object that only says it is open is not a session' (-not (Test-KnightSession ([pscustomobject]@{ State = 'Opened' })))
# Then the module's own cleanup call, here and not on a host, with the hook run.ps1 sets: the allowlisted test's cleanup
# removes one file, so it works while the file is there and its `rm` exits 1 once it is gone.
$Cleanups = [System.Collections.Generic.List[object]]::new()
Watch-KnightCleanup (Get-Module Invoke-AtomicRedTeam) $Cleanups
function Invoke-Cleanup {
    $Cleanups.Clear()
    try {
        Invoke-AtomicTest T1082 -TestGuids $Guid -PathToAtomicsFolder /opt/atomics -Cleanup -NoExecutionLog -TimeoutSeconds 60 -ErrorAction Stop *> $null
    } catch {
        return -1
    }
    return Get-KnightCleanupOutcome $Cleanups
}
$Left = '/tmp/T1082.txt'
[System.IO.File]::WriteAllText($Left, 'x')
Test-That 'a cleanup that works is outcome 0' ((Invoke-Cleanup) -eq 0)
Test-That 'the cleanup removed its file' (-not (Test-Path -LiteralPath $Left))
Test-That 'a cleanup that exits 1 is outcome 6' ((Invoke-Cleanup) -eq 6)
# A command really past its limit: the module's one reply says so. An error is no pass.
$Late = [System.Collections.Generic.List[object]]::new()
try {
    $Late.Add((& (Get-Module Invoke-AtomicRedTeam) { Invoke-ExecuteCommand 'sleep 5' 'sh' 'linux' 1 6> $null }))
} catch {
    $Late.Clear()
}
Test-That 'a command past its limit says so' ($Late.Count -eq 1 -and $Late[0].IsTimeOut -is [bool] -and $Late[0].IsTimeOut)
# And such a reply through the module's cleanup call. This stand-in replaces the module's function for the rest of the test.
& (Get-Module Invoke-AtomicRedTeam) { function script:Invoke-ExecuteCommand { [pscustomobject]@{ ExitCode = 0; IsTimeOut = $true } } }
Test-That 'a cleanup past its time limit is outcome 6' ((Invoke-Cleanup) -eq 6)
# The module hands the same reply to Knight's logger, so a test past its limit leaves its mark through the module's own call.
$Marked = "$Dir/marked.jsonl"
try { Invoke-AtomicTest T1082 -TestGuids $Guid -PathToAtomicsFolder /opt/atomics -LoggingModule Knight-ExecutionLogger -ExecutionLogPath $Marked -TimeoutSeconds 60 -ErrorAction Stop *> $null } catch { }
Test-That 'a test past its time limit is marked through the module' (Test-Path -LiteralPath "$Marked.late" -PathType Leaf)

# The build keeps no log: every file this test wrote is removed, and the folder is checked gone.
Remove-Item -LiteralPath $Dir -Recurse -Force
Test-That 'the self-test leaves no file behind' (-not (Test-Path -LiteralPath $Dir))

if ($Failed.Count -gt 0) {
    foreach ($Name in $Failed) { [Console]::Error.WriteLine("knight-selftest: failed: $Name") }
    exit 1
}
[Console]::Out.WriteLine("knight-selftest: ok, $Count checks")
exit 0
