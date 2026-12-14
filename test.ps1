[CmdletBinding(DefaultParameterSetName='Quick')]
param(
    [Parameter(ParameterSetName='Quick')][switch]$Quick,
    [Parameter(ParameterSetName='Full',Mandatory=$true)][switch]$Full,
    [Parameter(ParameterSetName='Docker',Mandatory=$true)][switch]$Docker,
    [Parameter(ParameterSetName='Clean',Mandatory=$true)][switch]$Clean
)
$ErrorActionPreference = 'Stop'
$mode = $PSCmdlet.ParameterSetName.ToLowerInvariant()
$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($uv) { $exe = $uv.Source } else { $exe = Join-Path $PSScriptRoot '.tools/uv/uv.exe' }
if (-not (Test-Path $exe)) { throw 'uv not found. Use the existing project uv installation.' }
& $exe run --no-project --python 3.13 python (Join-Path $PSScriptRoot 'test_runner.py') $mode
exit $LASTEXITCODE
