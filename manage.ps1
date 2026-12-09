param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'install', 'restore')]
    [string]$Action = 'status',
    [string]$ToolPath = (Join-Path $PSScriptRoot 'puncfix.exe')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Target = Join-Path ([Environment]::GetFolderPath('System')) 'InputService.dll'
$Exe = [IO.Path]::GetFullPath($ToolPath)
$State = Join-Path (Split-Path -Parent $Exe) 'puncfix-backup'
$LegacyBackup = Join-Path $State 'InputService.original.dll'
$LegacyPatched = Join-Path $State 'InputService.patched.dll'
$LegacyAcl = Join-Path $State 'original-acl.txt'

function Get-Hash([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
}

function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-Hash $Path).ToLowerInvariant() -ne $Expected.ToLowerInvariant()) { throw "Unexpected file content: $Path" }
}

function Assert-PlainPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point: $($item.FullName)"
        }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
}

function Invoke-Tool([string[]]$Arguments) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = (($Arguments | ForEach-Object {
        if ($_.Contains('"')) { throw 'Unexpected quote in tool argument.' }
        '"' + $_ + '"'
    }) -join ' ')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $outputText = $stdout.GetAwaiter().GetResult()
        $errorText = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw "puncfix failed: $errorText" }
        if ($outputText) { Write-Output $outputText.TrimEnd() }
    } finally { $process.Dispose() }
}

function Get-Manifest([string]$Path) {
    $manifest = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.schema -ne 1 -or $manifest.rule -ne 'chs-punctuation-v1' -or
        $manifest.original_sha256 -notmatch '^[0-9a-fA-F]{64}$' -or
        $manifest.patched_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid patch manifest: $Path"
    }
    return $manifest
}

function Test-Pair([string]$Original, [string]$Patched, [string]$Manifest) {
    if (-not (Test-Path -LiteralPath $Original) -or -not (Test-Path -LiteralPath $Patched) -or
        -not (Test-Path -LiteralPath $Manifest)) { return $false }
    try {
        foreach ($path in @($Original, $Patched, $Manifest)) { Assert-PlainPath $path }
        $m = Get-Manifest $Manifest
        Invoke-Tool @('verify-pair', $Original, $Patched, $Manifest) | Out-Null
        return ((Get-Hash $Original).ToLowerInvariant() -eq $m.original_sha256.ToLowerInvariant() -and
            (Get-Hash $Patched).ToLowerInvariant() -eq $m.patched_sha256.ToLowerInvariant())
    } catch { return $false }
}

function Get-Records {
    if (-not (Test-Path -LiteralPath $State)) { return @() }
    $records = @()
    foreach ($directory in Get-ChildItem -LiteralPath $State -Directory -Force -ErrorAction SilentlyContinue) {
        if ($directory.Name -notmatch '^[0-9a-fA-F]{64}$') { continue }
        $original = Join-Path $directory.FullName 'InputService.original.dll'
        $patched = Join-Path $directory.FullName 'InputService.patched.dll'
        $manifest = Join-Path $directory.FullName 'manifest.json'
        $acl = Join-Path $directory.FullName 'original-acl.txt'
        if ((Test-Pair $original $patched $manifest) -and (Test-Path -LiteralPath $acl)) {
            $records += [pscustomobject]@{ Original=$original; Patched=$patched; Manifest=$manifest; Acl=$acl; OriginalHash=(Get-Hash $original); PatchedHash=(Get-Hash $patched) }
        }
    }
    return $records
}

function Get-LegacyRecord {
    if (-not (Test-Path -LiteralPath $LegacyBackup) -or -not (Test-Path -LiteralPath $LegacyPatched) -or
        -not (Test-Path -LiteralPath $LegacyAcl)) { return $null }
    try {
        foreach ($path in @($LegacyBackup, $LegacyPatched, $LegacyAcl)) { Assert-PlainPath $path }
        Invoke-Tool @('verify-legacy', $LegacyBackup, $LegacyPatched) | Out-Null
        return [pscustomobject]@{ Original=$LegacyBackup; Patched=$LegacyPatched; Manifest=$null; Acl=$LegacyAcl; OriginalHash=(Get-Hash $LegacyBackup); PatchedHash=(Get-Hash $LegacyPatched) }
    } catch { return $null }
}

function Test-MicrosoftWindowsSignature([string]$Path) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    return $signature.Status -eq 'Valid' -and $null -ne $signature.SignerCertificate -and
        $signature.SignerCertificate.Subject -match 'CN=Microsoft Windows' -and
        $signature.SignerCertificate.Subject -match 'O=Microsoft Corporation'
}

function Get-SymbolFile([string]$Url, [string]$Destination) {
    $temporary = $Destination + '.' + [Guid]::NewGuid().ToString('N') + '.download'
    $response = $null
    $stream = $null
    $file = $null
    try {
        $request = [Net.HttpWebRequest]::Create($Url)
        $request.Timeout = 60000
        $request.ReadWriteTimeout = 15000
        $response = $request.GetResponse()
        if ($response.ContentLength -gt 268435456) { throw 'PDB exceeds size limit.' }
        $stream = $response.GetResponseStream()
        $file = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
        $buffer = New-Object byte[] 65536
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $total = 0L
        while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $total += $count
            if ($total -gt 268435456 -or $timer.Elapsed.TotalSeconds -gt 60) { throw 'PDB download exceeded size/time limit.' }
            $file.Write($buffer, 0, $count)
        }
        $file.Flush($true)
        $file.Dispose()
        $file = $null
        [IO.File]::Move($temporary, $Destination)
    } finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
    }
}

function New-VersionRecord([string]$Original, [string]$OriginalHash, [string]$Acl) {
    if (-not (Test-MicrosoftWindowsSignature $Original)) {
        throw 'InputService.dll is not a valid Microsoft Windows signed file; refusing to analyze it.'
    }
    $info = Invoke-Tool @('symbol-info', $Original) | Select-Object -Last 1 | ConvertFrom-Json
    if ($info.key -notmatch '^[0-9A-F]{33,40}$' -or
        $info.url -cne "https://msdl.microsoft.com/download/symbols/InputService.pdb/$($info.key)/InputService.pdb") { throw 'Invalid Microsoft symbol identity.' }
    $symbolRoot = Join-Path $State 'symbols'
    Initialize-State $symbolRoot
    $symbolDirectory = Join-Path $symbolRoot $info.key
    Initialize-State $symbolDirectory
    $pdb = Join-Path $symbolDirectory 'InputService.pdb'
    if (-not (Test-Path -LiteralPath $pdb)) {
        Get-SymbolFile $info.url $pdb
    }
    Assert-PlainPath $pdb
    if ((Get-Item -LiteralPath $pdb).Length -gt 268435456) { throw 'Downloaded PDB is too large.' }
    $manifestObject = Invoke-Tool @('analyze', $Original, $pdb) | Select-Object -Last 1 | ConvertFrom-Json
    if ($manifestObject.original_sha256 -ne $OriginalHash) { throw 'DLL changed during analysis.' }
    $recordDirectory = Join-Path $State $OriginalHash.ToLowerInvariant()
    Initialize-State $recordDirectory
    $backup = Join-Path $recordDirectory 'InputService.original.dll'
    $patched = Join-Path $recordDirectory 'InputService.patched.dll'
    $manifest = Join-Path $recordDirectory 'manifest.json'
    $aclFile = Join-Path $recordDirectory 'original-acl.txt'
    if (-not (Test-Path -LiteralPath $backup)) { [IO.File]::Copy($Original, $backup, $false) }
    if (-not (Test-Path -LiteralPath $aclFile)) { [IO.File]::WriteAllText($aclFile, $Acl) }
    $json = $manifestObject | ConvertTo-Json -Compress
    if (-not (Test-Path -LiteralPath $manifest)) { [IO.File]::WriteAllText($manifest, $json) }
    foreach ($path in @($backup, $aclFile, $manifest)) { Assert-PlainPath $path }
    if (((Get-Manifest $manifest) | ConvertTo-Json -Compress) -cne $json) { throw 'Stored manifest differs from current analysis.' }
    Assert-Hash $backup $OriginalHash
    if (-not (Test-Path -LiteralPath $patched)) { Invoke-Tool @('prepare', $backup, $manifest, $patched) | Out-Null }
    Assert-PlainPath $patched
    Invoke-Tool @('verify-pair', $backup, $patched, $manifest) | Out-Null
    Invoke-Tool @('load-check', $patched, $backup, $manifest) | Out-Null
    if ((Get-Hash $backup).ToLowerInvariant() -ne $OriginalHash.ToLowerInvariant() -or
        (Get-Content -LiteralPath $aclFile -Raw -Encoding UTF8) -ne $Acl) { throw 'Version backup verification failed.' }
    [pscustomobject]@{ Original=$backup; Patched=$patched; Manifest=$manifest; Acl=$aclFile; OriginalHash=(Get-Hash $backup); PatchedHash=(Get-Hash $patched) }
}

function Set-OriginalAcl([string]$Path, [string]$Sddl) {
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetSecurityDescriptorSddlForm($Sddl)
    [IO.File]::SetAccessControl($Path, $acl)
}

function Initialize-State([string]$Directory = $State) {
    if (-not (Test-Path -LiteralPath $Directory)) {
        Assert-PlainPath (Split-Path -Parent $Directory)
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
        foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
            $identity = New-Object Security.Principal.SecurityIdentifier $sid
            $rule = New-Object Security.AccessControl.FileSystemAccessRule(
                $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($Directory, $acl)
    }
    Assert-PlainPath $Directory
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) { throw "Not a directory: $Directory" }
    $acl = Get-Acl -LiteralPath $Directory
    if (-not $acl.AreAccessRulesProtected -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
        throw "Backup directory has unexpected permissions: $Directory"
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and
            $rule.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
            throw "Backup directory is accessible to an unexpected identity: $Directory"
        }
    }
}

function Enable-FilePrivileges {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class PuncfixPrivileges {
    [StructLayout(LayoutKind.Sequential)] struct Luid { public uint Low; public int High; }
    [StructLayout(LayoutKind.Sequential)] struct Privileges {
        public uint Count; public Luid Luid; public uint Attributes;
    }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr p, uint access, out IntPtr token);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool LookupPrivilegeValue(string system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError=true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disable, ref Privileges state,
        uint length, IntPtr previous, IntPtr returned);
    public static void Enable(string name) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        try {
            Luid luid;
            if (!LookupPrivilegeValue(null, name, out luid))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var state = new Privileges { Count=1, Luid=luid, Attributes=2 };
            bool ok = AdjustTokenPrivileges(token, false, ref state, 0, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!ok || error != 0) throw new Win32Exception(error);
        } finally { CloseHandle(token); }
    }
}
'@
    [PuncfixPrivileges]::Enable('SeTakeOwnershipPrivilege')
    [PuncfixPrivileges]::Enable('SeRestorePrivilege')
}

function Replace-ProtectedFile([string]$Source, [string]$ExpectedCurrent, [string]$ExpectedNew, [string]$Sddl) {
    $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor $Sddl
    if (-not ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
        throw 'Expected the protected Windows DLL ACL; refusing inherited permissions.'
    }
    Assert-Hash $Target $ExpectedCurrent
    Assert-Hash $Source $ExpectedNew
    Assert-PlainPath $Target
    Assert-PlainPath $Source
    $directory = Split-Path -Parent $Target
    $id = [Guid]::NewGuid().ToString('N')
    $stagingDirectory = Join-Path $directory "puncfix-stage-$id"
    Initialize-State $stagingDirectory
    $stage = Join-Path $stagingDirectory 'replacement.dll'
    $displaced = Join-Path $stagingDirectory 'displaced.dll'
    [IO.File]::Copy($Source, $stage, $false)
    $replaced = $false
    try {
        Assert-Hash $stage $ExpectedNew
        $owner = New-Object Security.AccessControl.FileSecurity
        $admin = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $owner.SetOwner($admin)
        [IO.File]::SetAccessControl($Target, $owner)
        $workingAcl = Get-Acl -LiteralPath $Target
        $workingAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $admin, 'FullControl', 'Allow')))
        [IO.File]::SetAccessControl($Target, $workingAcl)
        Assert-Hash $Target $ExpectedCurrent
        # Replace the directory entry, never write through the WinSxS hard link.
        [IO.File]::Replace($stage, $Target, $displaced, $false)
        $replaced = $true
        Assert-Hash $Target $ExpectedNew
    }
    catch {
        $failure = $_
        if (Test-Path -LiteralPath $displaced) {
            Assert-Hash $displaced $ExpectedCurrent
            if (Test-Path -LiteralPath $Target) {
                $failedHash = Get-Hash $Target
                if ($failedHash -eq $ExpectedNew) {
                    [IO.File]::Replace($displaced, $Target, $null, $false)
                } elseif ($failedHash -ne $ExpectedCurrent) {
                    throw "Replacement failed and target changed unexpectedly. Recovery file: $displaced"
                }
            } else {
                [IO.File]::Move($displaced, $Target)
            }
            $replaced = $false
        }
        throw $failure
    }
    finally {
        # The displaced file may still be hard-linked to the component store.
        $cleanupErrors = @()
        foreach ($path in @($Target, $displaced)) {
            if (Test-Path -LiteralPath $path) {
                try { Set-OriginalAcl $path $Sddl }
                catch { $cleanupErrors += "ACL restore failed for ${path}: $_" }
            }
        }
        if (Test-Path -LiteralPath $stage) {
            try { Remove-Item -LiteralPath $stage }
            catch { $cleanupErrors += "Staging cleanup failed: $_" }
        }
        if (-not (Test-Path -LiteralPath $displaced)) {
            try { [IO.Directory]::Delete($stagingDirectory, $false) }
            catch { $cleanupErrors += "Staging directory cleanup failed: $_" }
        }
        if ($cleanupErrors.Count -gt 0) { throw ($cleanupErrors -join "`n") }
    }
    Assert-Hash $Target $ExpectedNew
    if ((Get-Acl -LiteralPath $Target).Sddl -ne $Sddl) {
        throw "Content installed, but ACL verification failed. Keep backup: $State"
    }
    if ($replaced) {
        # Removing this temporary link does not remove the component-store link.
        Remove-Item -LiteralPath $displaced
        [IO.Directory]::Delete($stagingDirectory, $false)
    }
}

try {
    if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
    Assert-PlainPath $Target
    $current = Get-Hash $Target
    $records = @(Get-Records)
    $legacy = Get-LegacyRecord
    if ($null -ne $legacy) { $records += $legacy }
    $matching = @($records | Where-Object { $_.PatchedHash -eq $current })
    $record = if ($matching.Count -gt 0) { $matching[0] } else { $null }
    $signedOriginal = $false
    if ($null -eq $record) { $signedOriginal = Test-MicrosoftWindowsSignature $Target }
    if ($Action -eq 'status') {
        $status = if ($null -ne $record) { 'patched' }
            elseif ($signedOriginal) { 'candidate' } else { 'unknown' }
        Write-Output "DLL: $Target"
        Write-Output "State: $status"
        Write-Output "SHA256: $current"
        Write-Output "Backup directory: $State"
        if ($status -eq 'candidate') { Write-Output 'Compatibility is checked on deployment using matching Microsoft symbols and instruction rules.' }
        if ($status -eq 'unknown') { Write-Output 'No verified patch backup or trusted original found. Keep all backup files.' }
        exit 0
    }
    $principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated Windows PowerShell.'
    }
    if ($Action -eq 'restore' -and $signedOriginal) {
        Write-Output 'Current DLL is a signed original; nothing to restore. Older backups will not replace it.'
        exit 0
    }
    if ($null -eq $record -and -not $signedOriginal) {
        throw 'Unknown modified DLL or missing/corrupt backup. Refusing to write a system file.'
    }
    Initialize-State
    if ($null -ne $record) {
        foreach ($path in @($record.Original, $record.Patched, $record.Acl)) { Assert-PlainPath $path }
        Initialize-State (Split-Path -Parent $record.Original)
        if ($Action -eq 'install') {
            Write-Output 'Already patched; original backup verified; no change.'
            exit 0
        }
        $source = $record.Original
        $expectedNew = $record.OriginalHash
    } else {
        $originalAcl = (Get-Acl -LiteralPath $Target).Sddl
        $record = New-VersionRecord $Target $current $originalAcl
        $source = $record.Patched
        $expectedNew = $record.PatchedHash
    }
    $savedAcl = [IO.File]::ReadAllText($record.Acl)
    Enable-FilePrivileges
    Replace-ProtectedFile $source $current $expectedNew $savedAcl
    Write-Output "Completed: $Action. Disk content and permissions verified."
    Write-Output 'Restart Windows when ready so all input hosts load the selected DLL.'
    Write-Output 'Keep this executable and its sibling puncfix-backup directory to restore later.'
}
catch {
    Write-Error -ErrorAction Continue $_
    exit 1
}
