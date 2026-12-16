#requires -Version 5.1
[CmdletBinding()]
param([switch]$SkipPython)

$ErrorActionPreference = 'Continue'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$ToolsDir = Join-Path $Root 'tools'
$LogDir = Join-Path $Root 'logs'
New-Item -ItemType Directory -Force -Path $ToolsDir,$LogDir | Out-Null
$Log = Join-Path $LogDir 'external_tools_install.log'
Start-Transcript -Path $Log -Append -ErrorAction SilentlyContinue | Out-Null
Push-Location $Root
$script:HadErrors = $false

function Write-Step($msg) { Write-Host "`n=== $msg ===" -ForegroundColor Cyan }
function Warn($msg) { $script:HadErrors = $true; Write-Host "WARNING: $msg" -ForegroundColor Yellow }
function Ok($msg) { Write-Host "OK: $msg" -ForegroundColor Green }

function Download-File($Url, $OutFile) {
    Remove-Item $OutFile -Force -ErrorAction SilentlyContinue
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        Write-Host "Downloading with curl: $Url"
        & curl.exe -L --fail --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 600 -o $OutFile $Url
        if ($LASTEXITCODE -eq 0 -and (Test-Path $OutFile)) { return $true }
        Warn "curl failed for $Url (exit $LASTEXITCODE). Trying PowerShell download."
    }
    try {
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 600 -Headers @{ 'User-Agent'='NEXUS-X-Installer/8.0' }
        return (Test-Path $OutFile)
    } catch {
        Warn "PowerShell download failed: $($_.Exception.Message)"
        return $false
    }
}

function Test-Zip($Path) {
    if (-not (Test-Path $Path)) { return $false }
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $z = [System.IO.Compression.ZipFile]::OpenRead($Path)
        $count = $z.Entries.Count
        $z.Dispose()
        return ($count -gt 0)
    } catch {
        Warn "Invalid ZIP archive: $Path ($($_.Exception.Message))"
        return $false
    }
}

function Try-WingetInstall($id) {
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { return $false }
    Write-Host "Optional winget attempt: $id ..." -ForegroundColor DarkYellow
    & winget.exe install -e --id $id --accept-package-agreements --accept-source-agreements --silent
    if ($LASTEXITCODE -eq 0) { Ok "$id installed/updated by winget."; return $true }
    Write-Host "winget returned $LASTEXITCODE; using direct download/fallback instead." -ForegroundColor DarkYellow
    return $false
}

Write-Host 'NEXUS-X EXTERNAL FORENSICS TOOL INSTALLER' -ForegroundColor Cyan
Write-Host "Root: $Root"
Write-Host "Log:  $Log"

# ---------------------------------------------------------------------------
# ExifTool - official Windows executable archive.
# The official ExifTool installation page documents the Windows ZIP package.
# ---------------------------------------------------------------------------
Write-Step 'ExifTool'
$ExifDir = Join-Path $ToolsDir 'exiftool'
New-Item -ItemType Directory -Force -Path $ExifDir | Out-Null
$ExifZip = Join-Path $env:TEMP 'nexus_exiftool.zip'
try {
    $url = 'https://exiftool.org/exiftool-13.59_64.zip'
    if (Download-File $url $ExifZip -and Test-Zip $ExifZip) {
        $tmp = Join-Path $env:TEMP 'nexus_exiftool_extract'
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        Expand-Archive -Path $ExifZip -DestinationPath $tmp -Force
        $ex = Get-ChildItem -Path $tmp -Filter 'exiftool(-k).exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $ex) { $ex = Get-ChildItem -Path $tmp -Filter 'exiftool.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1 }
        if ($ex) {
            Copy-Item $ex.FullName (Join-Path $ExifDir 'exiftool.exe') -Force
            $lib = Get-ChildItem -Path $ex.Directory.FullName -Directory -Filter 'exiftool_files' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($lib) { Copy-Item $lib.FullName $ExifDir -Recurse -Force }
            Ok 'ExifTool ready.'
        } else { Warn 'ExifTool executable was not found after extraction.' }
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    } else { Warn 'ExifTool archive download/validation failed.' }
} catch { Warn "ExifTool setup failed: $($_.Exception.Message)" }
Remove-Item $ExifZip -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------------------
# FFmpeg / FFprobe - direct ZIP fallback so a broken WinGet does not block it.
# ---------------------------------------------------------------------------
Write-Step 'FFmpeg / FFprobe'
$FfmpegDir = Join-Path $ToolsDir 'ffmpeg'
$FfmpegBin = Join-Path $FfmpegDir 'bin'
New-Item -ItemType Directory -Force -Path $FfmpegBin | Out-Null
$FfmpegZip = Join-Path $env:TEMP 'nexus_ffmpeg_essentials.zip'
$ffmpegReady = $false
try {
    if (Try-WingetInstall 'Gyan.FFmpeg') {
        $ffmpegReady = $true
    }
    if (-not $ffmpegReady) {
        $url = 'https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip'
        if (Download-File $url $FfmpegZip -and Test-Zip $FfmpegZip) {
            $tmp = Join-Path $env:TEMP 'nexus_ffmpeg_extract'
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            Expand-Archive -Path $FfmpegZip -DestinationPath $tmp -Force
            $ff = Get-ChildItem -Path $tmp -Filter 'ffmpeg.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            $fp = Get-ChildItem -Path $tmp -Filter 'ffprobe.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ff -and $fp) {
                Copy-Item $ff.FullName (Join-Path $FfmpegBin 'ffmpeg.exe') -Force
                Copy-Item $fp.FullName (Join-Path $FfmpegBin 'ffprobe.exe') -Force
                $ffplay = Get-ChildItem -Path $tmp -Filter 'ffplay.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($ffplay) { Copy-Item $ffplay.FullName (Join-Path $FfmpegBin 'ffplay.exe') -Force }
                $ffmpegReady = $true
                Ok 'FFmpeg and FFprobe ready from direct Windows build.'
            } else { Warn 'FFmpeg executables were not found after extraction.' }
            Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        } else { Warn 'FFmpeg direct archive download/validation failed.' }
    }
} catch { Warn "FFmpeg setup failed: $($_.Exception.Message)" }
Remove-Item $FfmpegZip -Force -ErrorAction SilentlyContinue
if (-not $ffmpegReady) { Warn 'FFmpeg is still unavailable.' }

# ---------------------------------------------------------------------------
# Steghide - official project Windows package hosted on SourceForge.
# ---------------------------------------------------------------------------
Write-Step 'Steghide'
$StegDir = Join-Path $ToolsDir 'steghide'
New-Item -ItemType Directory -Force -Path $StegDir | Out-Null
$StegZip = Join-Path $env:TEMP 'nexus_steghide.zip'
try {
    $url = 'https://sourceforge.net/projects/steghide/files/steghide/0.5.1/steghide-0.5.1-win32.zip/download'
    if (Download-File $url $StegZip -and Test-Zip $StegZip) {
        $tmp = Join-Path $env:TEMP 'nexus_steghide_extract'
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        Expand-Archive -Path $StegZip -DestinationPath $tmp -Force
        $exe = Get-ChildItem -Path $tmp -Filter 'steghide.exe' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($exe) { Copy-Item $exe.FullName (Join-Path $StegDir 'steghide.exe') -Force; Ok 'Steghide ready.' }
        else { Warn 'Steghide executable was not found after extraction.' }
        Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    } else { Warn 'Steghide archive download/validation failed.' }
} catch { Warn "Steghide setup failed: $($_.Exception.Message)" }
Remove-Item $StegZip -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------------------
# WSL tools. Prefer an already-installed Linux distro; otherwise request WSL
# installation. Do not require WinGet/Debian specifically.
# ---------------------------------------------------------------------------
Write-Step 'WSL forensic tools (Binwalk / Foremost / Zsteg / file / strings)'
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
    Warn 'WSL is not installed. Requesting Windows WSL installation.'
    & wsl.exe --install --no-launch
    if ($LASTEXITCODE -ne 0) { Warn "WSL install request returned $LASTEXITCODE. Reboot Windows if requested, then rerun the installer." }
    else { Warn 'WSL was enabled. Reboot Windows, then rerun this installer.' }
} else {
    $distros = ((& wsl.exe -l -q 2>$null) -join "`n") -replace "`0", ''
    $distro = $null
    foreach ($candidate in @('Debian','Ubuntu','Ubuntu-24.04','Ubuntu-22.04')) {
        if ($distros -match "(?im)^$([regex]::Escape($candidate))\s*$") { $distro = $candidate; break }
    }
    if (-not $distro) {
        $first = ($distros -split "`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
        if ($first) { $distro = $first.Trim() }
    }
    if (-not $distro) {
        Write-Host 'No WSL Linux distribution found. Requesting Debian installation through WSL directly (not WinGet)...' -ForegroundColor Yellow
        & wsl.exe --install -d Debian --no-launch
        if ($LASTEXITCODE -ne 0) { Warn "WSL Debian installation request returned $LASTEXITCODE. Reboot and rerun if Windows requested it." }
        else { Warn 'Debian was requested through WSL. Reboot Windows, launch Debian once, then rerun the installer.' }
    } else {
        Write-Host "Using WSL distro: $distro" -ForegroundColor Yellow
        $linuxSetup = @'
set -u
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update
sudo apt-get install -y binutils file foremost ruby-full ruby-dev build-essential pkg-config curl
if ! command -v binwalk >/dev/null 2>&1; then sudo apt-get install -y binwalk || true; fi
if ! command -v binwalk >/dev/null 2>&1; then
  if ! command -v cargo >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y || true
    [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
  fi
  command -v cargo >/dev/null 2>&1 && cargo install binwalk || true
fi
command -v zsteg >/dev/null 2>&1 || sudo gem install zsteg --no-document || true
printf '\nNEXUS-X WSL FORENSICS CHECK\n'
for x in binwalk foremost zsteg file strings; do if command -v "$x" >/dev/null 2>&1; then echo "READY $x"; else echo "MISSING $x"; fi; done
'@
        $tmp = Join-Path $env:TEMP 'nexus_wsl_setup.sh'
        [IO.File]::WriteAllText($tmp,$linuxSetup,(New-Object System.Text.UTF8Encoding($false)))
        Get-Content -Raw $tmp | & wsl.exe -d $distro -- bash -s
        if ($LASTEXITCODE -eq 0) { Ok "WSL forensic setup completed in $distro." } else { Warn "WSL setup returned $LASTEXITCODE. Check the log/network and rerun." }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

if (-not $SkipPython) {
    Write-Step 'Python dependencies'
    $py = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($py) {
        & py.exe -3 -m pip install --upgrade pip
        if (Test-Path (Join-Path $Root 'requirements.txt')) { & py.exe -3 -m pip install -r (Join-Path $Root 'requirements.txt') }
    } else { Warn 'Python launcher (py) not found. Python dependencies were skipped.' }
}

Write-Step 'Final verification'
$check = Join-Path $Root 'scripts\check_external_tools.py'
if ((Get-Command py.exe -ErrorAction SilentlyContinue) -and (Test-Path $check)) {
    & py.exe -3 $check
    if ($LASTEXITCODE -ne 0) { Warn "Python external-tool verification returned $LASTEXITCODE." }
} else { Warn 'Could not run Python verification.' }

# Independent local-file checks so verification is useful even before PATH refresh.
$checks = @(
    @{Name='ExifTool'; Path=(Join-Path $ExifDir 'exiftool.exe')},
    @{Name='FFmpeg'; Path=(Join-Path $FfmpegBin 'ffmpeg.exe')},
    @{Name='FFprobe'; Path=(Join-Path $FfmpegBin 'ffprobe.exe')},
    @{Name='Steghide'; Path=(Join-Path $StegDir 'steghide.exe')}
)
foreach ($c in $checks) {
    if (Test-Path $c.Path) { Ok "$($c.Name): local executable present." }
    else { Warn "$($c.Name): local executable is missing." }
}

if ($script:HadErrors) {
    Write-Host "`nSETUP COMPLETED WITH ERRORS" -ForegroundColor Yellow
    Write-Host 'Review the warnings above and the installer log. Safe failures are not hidden.' -ForegroundColor Yellow
} else {
    Write-Host "`nSETUP COMPLETED" -ForegroundColor Green
}
Write-Host "Log file: $Log"
Write-Host 'Restart NEXUS-X and use REFRESH TOOL STATUS.' -ForegroundColor Green
try { Stop-Transcript | Out-Null } catch {}
Pop-Location
Read-Host 'Press ENTER to close this PowerShell window'
