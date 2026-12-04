$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'Boo\bin'
$dst = Join-Path $dir 'boo.exe'
if (Test-Path $dst) { Remove-Item -LiteralPath $dst }
$userPath = [Environment]::GetEnvironmentVariable('Path','User')
$parts = @($userPath -split ';' | Where-Object { $_ -and $_ -ne $dir })
[Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
Write-Host 'Boo executable removed. Saved assessment history was retained. Reopen your terminal.'
