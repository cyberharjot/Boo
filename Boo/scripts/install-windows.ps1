param([switch]$Upgrade)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -notin @('AMD64','x86')) { throw 'This package contains an x64 Windows executable.' }
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'bin\windows-amd64\boo.exe'
$dir = Join-Path $env:LOCALAPPDATA 'Boo\bin'
$dst = Join-Path $dir 'boo.exe'
$existing = Get-Command boo -ErrorAction SilentlyContinue
if ($existing -and ($existing.CommandType -ne 'Application' -or $existing.Source -ne $dst)) { throw "Another boo command exists: $($existing.Source). Resolve that PATH conflict before installing." }
if ((Test-Path $dst) -and -not $Upgrade) { throw 'Boo is already installed. Run with -Upgrade to back up and replace it.' }
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$stage = Join-Path $dir ('.boo-stage-' + [Guid]::NewGuid().ToString('N') + '.exe')
try {
    Copy-Item -LiteralPath $src -Destination $stage
    & $stage --version
    if ($LASTEXITCODE -ne 0) { throw 'Staged executable did not run.' }
    if (Test-Path $dst) {
        $backup = $dst + '.backup.' + [Guid]::NewGuid().ToString('N')
        Copy-Item -LiteralPath $dst -Destination $backup
        Write-Host "Previous executable saved to $backup"
        [IO.File]::Replace($stage,$dst,$null)
    } else { Move-Item -LiteralPath $stage -Destination $dst }
} finally { if (Test-Path $stage) { Remove-Item -LiteralPath $stage -Force } }
$userPath = [Environment]::GetEnvironmentVariable('Path','User')
$parts = @($userPath -split ';' | Where-Object { $_ })
if ($parts -notcontains $dir) { [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'User') }
Write-Host 'Installed. Open a new PowerShell or CMD window and run boo --version.'
