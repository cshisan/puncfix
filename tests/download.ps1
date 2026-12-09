# Optional network test. Imports functions only; never runs the installer entry point.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'manage.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw 'Installer parse errors.' }
foreach ($function in $ast.FindAll({
    param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]
}, $false)) { . ([scriptblock]::Create($function.Extent.Text)) }
$Exe = Join-Path $root 'target\release\puncfix.exe'
$original = Join-Path $root 'release\puncfix-backup\InputService.original.dll'
$info = Invoke-Tool @('symbol-info', $original) | ConvertFrom-Json
$directory = Join-Path $root ('target\download-test-' + [Guid]::NewGuid().ToString('N'))
Initialize-State $directory
$pdb = Join-Path $directory 'InputService.pdb'
Get-SymbolFile $info.url $pdb
$manifest = Invoke-Tool @('analyze', $original, $pdb) | ConvertFrom-Json
if ($manifest.original_sha256 -ne (Get-Hash $original) -or $manifest.pdb_key -ne $info.key) {
    throw 'Downloaded symbols did not match baseline.'
}
if (@(Get-ChildItem -LiteralPath $directory -Filter '*.download').Count -ne 0) { throw 'Partial download left behind.' }
Write-Output "PASS: real Microsoft symbol download, cache write and full analysis. Files at $directory"
