# Installs the latest release of MQTTWeaver for the current user (Windows).
#   irm https://raw.githubusercontent.com/AbdullahZeynel/mqttweaver/main/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$from = if ($env:MQTTWEAVER_DOWNLOAD) { $env:MQTTWEAVER_DOWNLOAD } else { 'https://github.com/AbdullahZeynel/mqttweaver/releases/latest/download' }
$bin = Join-Path $env:LOCALAPPDATA 'Programs\mqttweaver'
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$file = "mqttweaver-windows-$arch.zip"

$tmp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid())
New-Item -ItemType Directory $tmp | Out-Null
try {
    Invoke-WebRequest -UseBasicParsing "$from/$file" -OutFile "$tmp\$file"
    Invoke-WebRequest -UseBasicParsing "$from/checksums.txt" -OutFile "$tmp\checksums.txt"
    $line = Get-Content "$tmp\checksums.txt" | Where-Object { $_.EndsWith(" $file") }
    if (-not $line -or $line.Split(' ')[0] -ne (Get-FileHash "$tmp\$file" -Algorithm SHA256).Hash) { throw 'the checksum does not match' }
    New-Item -ItemType Directory -Force $bin | Out-Null
    Expand-Archive -Force "$tmp\$file" $bin
} finally {
    Remove-Item -Recurse -Force $tmp
}

$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($path -split ';') -notcontains $bin) {
    [Environment]::SetEnvironmentVariable('Path', "$path;$bin".TrimStart(';'), 'User')
}
Write-Host "$(& "$bin\mqttweaver.exe" --version) installed. Open a new terminal and run: mqttweaver"
