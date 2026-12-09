$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $root 'manage.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw 'Installer parse errors.' }
# Import definitions only; never execute the installer entry point in tests.
foreach ($function in $ast.FindAll({
    param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$sandbox = Join-Path $root ('target\replacement-test-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($sandbox)
$State = Join-Path $sandbox 'backup'
$Target = Join-Path $sandbox 'InputService.dll'
$original = Join-Path $sandbox 'original.dll'
$candidate = Join-Path $sandbox 'InputService.patched.dll'
$exe = Join-Path $root 'target\release\puncfix.exe'
$Exe = $exe
$OriginalHash = '069AE926409DD45DC64E4CFF591246FC09FA41F1689ACB09D123792513D2A377'
$PatchedHash = 'BF5FBE331836A749BEA9F2433053AD029C54EE0323FEC01678F4C9D56D314C1F'
$systemDll = Join-Path ([Environment]::GetFolderPath('System')) 'InputService.dll'
$systemHash = Get-Hash $systemDll
[IO.File]::Copy((Join-Path $root 'release\puncfix-backup\InputService.original.dll'), $original)
Assert-Hash $original $OriginalHash
$manifest = Join-Path $sandbox 'manifest.json'
[IO.File]::WriteAllText($manifest, (Invoke-Tool @('legacy-manifest', $original)))
Invoke-Tool @('prepare', $original, $manifest, $candidate)
Enable-FilePrivileges
$windowsAcl = (Get-Acl -LiteralPath (Join-Path ([Environment]::GetFolderPath('System')) 'InputService.dll')).Sddl
Set-OriginalAcl $original $windowsAcl
[void](New-Item -ItemType HardLink -Path $Target -Target $original)
$acl = (Get-Acl -LiteralPath $Target).Sddl
Initialize-State
Replace-ProtectedFile $candidate $OriginalHash $PatchedHash $acl
Assert-Hash $Target $PatchedHash
Assert-Hash $original $OriginalHash
if ((Get-Acl -LiteralPath $original).Sddl -ne $acl) { throw 'Hard-link ACL changed.' }
Replace-ProtectedFile $original $PatchedHash $OriginalHash $acl
Assert-Hash $Target $OriginalHash
$locked = [IO.File]::Open($Target, 'Open', 'Read', 'Read')
try {
    $failed = $false
    try { Replace-ProtectedFile $candidate $OriginalHash $PatchedHash $acl }
    catch { $failed = $true }
    if (-not $failed) { throw 'Expected locked-file refusal.' }
} finally { $locked.Dispose() }
Assert-Hash $Target $OriginalHash
if ((Get-Acl -LiteralPath $Target).Sddl -ne $acl) { throw 'Failed replacement changed ACL.' }
$failed = $false
try { Replace-ProtectedFile $candidate $PatchedHash $OriginalHash $acl }
catch { $failed = $true }
if (-not $failed) { throw 'Expected version-mismatch refusal.' }
Assert-Hash $Target $OriginalHash
Write-Output 'PASS: hard-link preservation, install/restore, ACL preservation, locked-file failure, hash refusal.'

# Exercise the production entry point with only its target redirected to the sandbox.
$entryScript = [IO.File]::ReadAllText((Join-Path $root 'manage.ps1'))
$targetLine = '$Target = Join-Path ([Environment]::GetFolderPath(''System'')) ''InputService.dll'''
if (-not $entryScript.Contains($targetLine)) { throw 'Test target redirection no longer matches.' }
$entryScript = $entryScript.Replace($targetLine, '$Target = $env:PUNCFIX_TEST_TARGET')
$testScript = Join-Path $sandbox 'manage-test.ps1'
[IO.File]::WriteAllText($testScript, $entryScript)
$portableExe = Join-Path $sandbox 'puncfix.exe'
[IO.File]::Copy($exe, $portableExe)
$symbolInfo = Invoke-Tool @('symbol-info', $original) | ConvertFrom-Json
$portableState = Join-Path $sandbox 'puncfix-backup'
Initialize-State $portableState
$symbolRoot = Join-Path $portableState 'symbols'
Initialize-State $symbolRoot
$symbolDirectory = Join-Path $symbolRoot $symbolInfo.key
Initialize-State $symbolDirectory
[IO.File]::Copy((Join-Path $env:TEMP 'puncfix-diagnostics\InputService.pdb'), (Join-Path $symbolDirectory 'InputService.pdb'))
$env:PUNCFIX_TEST_TARGET = $Target
foreach ($action in @('install', 'install', 'restore', 'restore')) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action $action -ToolPath $portableExe
    if ($LASTEXITCODE -ne 0) { throw "Full entry point failed: $action" }
    $expected = if ($action -eq 'install') { $PatchedHash } else { $OriginalHash }
    Assert-Hash $Target $expected
    $versionDirectory = Join-Path $portableState $OriginalHash.ToLowerInvariant()
    Assert-Hash (Join-Path $versionDirectory 'InputService.original.dll') $OriginalHash
    if ((Get-Acl -LiteralPath $Target).Sddl -ne $acl) { throw 'Entry point changed original ACL.' }
}
Assert-Hash $systemDll $systemHash
Write-Output 'PASS: complete portable install/restore entry point, adjacent backup, duplicate operations; system DLL unchanged.'

# Synthetic second layout verifies selection among multiple version backups.
$adaptiveOutput = @(& py (Join-Path $PSScriptRoot 'adaptive.py'))
if ($LASTEXITCODE -ne 0) { throw 'Adaptive layout fixture failed.' }
$layoutDirectory = $adaptiveOutput[-1]
$layoutManifest = Get-Manifest (Join-Path $layoutDirectory 'manifest.json')
$layoutState = Join-Path $portableState $layoutManifest.original_sha256
Initialize-State $layoutState
foreach ($name in @('InputService.original.dll', 'InputService.patched.dll', 'manifest.json')) {
    [IO.File]::Copy((Join-Path $layoutDirectory $name), (Join-Path $layoutState $name))
}
[IO.File]::WriteAllText((Join-Path $layoutState 'original-acl.txt'), $acl)
Replace-ProtectedFile (Join-Path $layoutState 'InputService.patched.dll') $OriginalHash $layoutManifest.patched_sha256 $acl
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action restore -ToolPath $portableExe
if ($LASTEXITCODE -ne 0) { throw 'Second-layout restore failed.' }
Assert-Hash $Target $layoutManifest.original_sha256
# Synthetic fixtures are unsigned, so installer must refuse to deploy them.
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action install -ToolPath $portableExe
if ($LASTEXITCODE -eq 0) { throw 'Unsigned layout accepted for install.' }
Assert-Hash $Target $layoutManifest.original_sha256
Replace-ProtectedFile $original $layoutManifest.original_sha256 $OriginalHash $acl
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action restore -ToolPath $portableExe
if ($LASTEXITCODE -ne 0) { throw 'Signed original no-op restore failed.' }
Assert-Hash $Target $OriginalHash
Write-Output 'PASS: multiple version selection, unsigned deployment refusal, no downgrade of a signed original.'

# Legacy layout has no manifest or PDB and must still restore completely offline.
$legacyDirectory = Join-Path $sandbox 'legacy-tool'
[void][IO.Directory]::CreateDirectory($legacyDirectory)
$legacyExe = Join-Path $legacyDirectory 'puncfix.exe'
[IO.File]::Copy($exe, $legacyExe)
$legacyState = Join-Path $legacyDirectory 'puncfix-backup'
Initialize-State $legacyState
[IO.File]::Copy($original, (Join-Path $legacyState 'InputService.original.dll'))
[IO.File]::Copy($candidate, (Join-Path $legacyState 'InputService.patched.dll'))
[IO.File]::WriteAllText((Join-Path $legacyState 'original-acl.txt'), $acl)
Replace-ProtectedFile $candidate $OriginalHash $PatchedHash $acl
foreach ($action in @('status', 'install', 'restore', 'restore')) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action $action -ToolPath $legacyExe
    if ($LASTEXITCODE -ne 0) { throw "Legacy operation failed: $action" }
}
Assert-Hash $Target $OriginalHash
if (Test-Path -LiteralPath (Join-Path $legacyState 'symbols')) { throw 'Legacy restore fetched symbols.' }
# Corrupt records cannot authorize restore, and signed originals never get downgraded.
$recordManifest = Join-Path $versionDirectory 'manifest.json'
$savedManifest = [IO.File]::ReadAllText($recordManifest)
$badManifest = $savedManifest | ConvertFrom-Json
$badManifest.rva += 1
[IO.File]::WriteAllText($recordManifest, ($badManifest | ConvertTo-Json -Compress))
Replace-ProtectedFile $candidate $OriginalHash $PatchedHash $acl
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action restore -ToolPath $portableExe
if ($LASTEXITCODE -eq 0) { throw 'Corrupt manifest accepted.' }
Assert-Hash $Target $PatchedHash
[IO.File]::WriteAllText($recordManifest, $savedManifest)
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $testScript -Action restore -ToolPath $portableExe
if ($LASTEXITCODE -ne 0) { throw 'Restore after manifest repair failed.' }

Remove-Item Env:\PUNCFIX_TEST_TARGET
Assert-Hash $systemDll $systemHash
Write-Output 'PASS: corrupt manifest refusal, offline legacy install/restore; system DLL unchanged.'
Write-Output "Isolated test files retained at $sandbox"
