# Runs one job of ci.yml in Ubuntu under Windows Subsystem for Linux 2 (WSL2) on a Windows machine made for the job
# (scripts/ci_job.py), with the Linux kernel WSL2 brings and Ubuntu's own Python and Docker:
#
#   pwsh scripts/wsl2.ps1 lab-6
#
# The clone must hold its files with their Linux line ends (git config core.autocrlf false before the checkout).
# Ubuntu is Canonical's own image for WSL, held by the SHA-256 published beside it. To move it: take the newest one that is
# at least seven days old from https://releases.ubuntu.com/24.04/, and change the release and the hash below together. No program
# watches for a newer one.
param([Parameter(Mandatory)][string]$Job)
$ErrorActionPreference = 'Stop'
# A program's exit code is read where it matters, below: a red job still hands its reports out.
$PSNativeCommandUseErrorActionPreference = $false
$env:WSL_UTF8 = '1'
$Release = '24.04.5'
$Sha256 = 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e'

function Invoke-Checked([string]$What, [scriptblock]$Do) {
    & $Do
    if ($LASTEXITCODE -ne 0) { throw "$What ended with exit $LASTEXITCODE" }
}

$clone = (git rev-parse --show-toplevel).Trim()
# The volume with the most room holds the Linux disk.
$volume = Get-PSDrive -PSProvider FileSystem | Sort-Object Free -Descending | Select-Object -First 1
$work = Join-Path $volume.Root 'knight-wsl2'
New-Item -ItemType Directory -Force $work | Out-Null
$system = Get-CimInstance Win32_OperatingSystem
"windows: $($system.Caption) $($system.Version), $env:NUMBER_OF_PROCESSORS cores, $([int]($system.TotalVisibleMemorySize / 1024)) MB, $([int]($volume.Free / 1GB)) GB free on $($volume.Root)"

# WSL gives Linux half the memory unless it is told otherwise. Windows keeps 2 GB. The Linux side stays up between two calls.
$memory = [int]($system.TotalVisibleMemorySize / 1MB) - 2
Set-Content -Path (Join-Path $env:USERPROFILE '.wslconfig') -Value "[wsl2]`nmemory=${memory}GB`nswap=4GB`nvmIdleTimeout=-1`n[general]`ninstanceIdleTimeout=-1"
wsl --version
if ($LASTEXITCODE -ne 0) { throw 'WSL is not on this machine' }

$image = Join-Path $work 'ubuntu.wsl'
if (-not (Test-Path $image)) {
    Invoke-Checked 'the download of Ubuntu' { curl.exe -sSL --proto '=https' --retry 3 -o $image "https://releases.ubuntu.com/24.04/ubuntu-${Release}-wsl-amd64.wsl" }
}
$got = (Get-FileHash -Algorithm SHA256 $image).Hash.ToLowerInvariant()
if ($got -ne $Sha256) { throw "the Ubuntu image has SHA-256 $got, not $Sha256" }
Invoke-Checked 'wsl --import' { wsl --import knight (Join-Path $work 'disk') $image --version 2 }
Invoke-Checked 'the switch to systemd' { wsl -d knight -u root -- sh -c 'printf "[boot]\nsystemd=true\n[network]\nhostname=knight-wsl2\n[interop]\nenabled=false\nappendWindowsPath=false\n" >/etc/wsl.conf' }
Invoke-Checked 'wsl --terminate' { wsl --terminate knight }
$inside = (wsl -d knight -u root -- wslpath -a ($clone -replace '\\', '/')).Trim()
Invoke-Checked 'the setup of Ubuntu' { wsl -d knight -u root -- bash "$inside/scripts/system_setup.sh" $inside }

# The event GitHub started this job for: Knight reads there whether a change comes from a fork, and refuses one.
$given = @()
if ($env:GITHUB_EVENT_PATH) {
    Copy-Item $env:GITHUB_EVENT_PATH (Join-Path $work 'event.json')
    $payload = (wsl -d knight -u root -- wslpath -a ((Join-Path $work 'event.json') -replace '\\', '/')).Trim()
    Invoke-Checked 'the copy of the event' { wsl -d knight -u root -- install -m 0644 $payload /srv/knight/event.json }
    $given = @("GITHUB_EVENT_NAME=$env:GITHUB_EVENT_NAME", 'GITHUB_EVENT_PATH=/srv/knight/event.json')
}

wsl -d knight -u knight --cd /srv/knight/clone -- env @given HOME=/srv/knight USER=knight PATH=/srv/knight/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin REPORTS=/srv/knight/reports python scripts/ci_job.py --this-machine-is-for-one-job --system wsl2 $Job
$code = $LASTEXITCODE
New-Item -ItemType Directory -Force (Join-Path $clone 'reports') | Out-Null
wsl -d knight -u root -- cp -r /srv/knight/reports/. "$inside/reports/"
if ($LASTEXITCODE -ne 0) { 'no report came back' }
exit $code
