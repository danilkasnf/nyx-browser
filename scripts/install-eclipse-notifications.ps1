# Windows PowerShell 5.1. The release exporter also uses the checks below.
[CmdletBinding()]
param(
    [string]$CertPath,
    [string]$MsixPath,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Nyx'),
    [switch]$Uninstall,
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'

function Assert-NyxCertificate($Certificate, [switch]$Removing) {
    if ($Certificate.Subject -cne 'CN=NyxLocalDev') { throw 'Unexpected Nyx publisher.' }
    $eku = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1) { throw 'Missing or ambiguous EKU.' }
    $oids = $eku[0].EnhancedKeyUsages | ForEach-Object { $_.Value }
    if ($oids -notcontains '1.3.6.1.5.5.7.3.3') { throw 'Code Signing EKU required.' }
    if ($oids -contains '1.3.6.1.5.5.7.3.1' -or $oids -contains '2.5.29.37.0') {
        throw 'Server Authentication or Any Purpose EKU forbidden.'
    }
    if ($Removing) { return }
    $now = Get-Date
    if ($Certificate.NotBefore -gt $now -or $Certificate.NotAfter -le $now) {
        throw 'Certificate is outside its validity period.'
    }
    if ($Certificate.NotAfter -lt $now.AddDays(90)) { Write-Warning 'Сертификат истекает менее чем через 90 дней.' }
}

function Get-NyxSigner([string]$Path) {
    if ([IO.Path]::GetExtension($Path) -ne '.msix') { throw 'Expected .msix' }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    # PowerShell can report CERT_E_UNTRUSTEDROOT as UnknownError. Accept only
    # that exact Windows trust error before import, never arbitrary errors.
    if ($sig.Status -ne 'Valid') {
        if (-not ('NyxTrust' -as [type])) {
            Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NyxTrust {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct FileInfo {
        public uint size;
        public string path;
        public IntPtr handle, subject;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Data {
        public uint size;
        public IntPtr policy, client;
        public uint ui, revocation, choice;
        public IntPtr file;
        public uint action;
        public IntPtr state, url;
        public uint flags, context;
        public IntPtr settings;
    }
    [DllImport("wintrust.dll", ExactSpelling=true)]
    static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref Data data);
    public static bool OnlyUntrustedRoot(string path) {
        Guid action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        FileInfo f = new FileInfo { size=(uint)Marshal.SizeOf(typeof(FileInfo)), path=path };
        Data d = new Data { size=(uint)Marshal.SizeOf(typeof(Data)), ui=2, choice=1,
            file=Marshal.AllocHGlobal((int)f.size) };
        try {
            Marshal.StructureToPtr(f, d.file, false);
            try { return WinVerifyTrust(new IntPtr(-1), ref action, ref d) == unchecked((int)0x800B0109); }
            finally { Marshal.DestroyStructure(d.file, typeof(FileInfo)); }
        } finally { Marshal.FreeHGlobal(d.file); }
    }
}
"@
        }
        if ($sig.Status -eq 'HashMismatch' -or ![NyxTrust]::OnlyUntrustedRoot($Path)) { throw $sig.StatusMessage }
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    Add-Type -AssemblyName System.Security
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $reader = [IO.StreamReader]::new($zip.GetEntry('AppxManifest.xml').Open())
        try {
            $xml = [xml]::new()
            $xml.XmlResolver = $null
            $xml.Load($reader)
        } finally { $reader.Dispose() }
        $pkg = $xml.Package
        if ($pkg.Identity.Name -cne 'Nyx.Desktop' -or $pkg.Identity.Publisher -cne 'CN=NyxLocalDev' -or
            $pkg.Properties.AllowExternalContent -ne 'true' -or $pkg.Applications.Application.Executable -cne 'Nyx.exe') {
            throw 'Unexpected sparse package manifest.'
        }
        $stream = $zip.GetEntry('AppxSignature.p7x').Open()
        $buffer = [IO.MemoryStream]::new()
        try { $stream.CopyTo($buffer); $bytes = $buffer.ToArray() }
        finally { $stream.Dispose(); $buffer.Dispose() }
        # AppxSignature.p7x contains a four-byte PKCX header followed by CMS.
        if ([Text.Encoding]::ASCII.GetString($bytes,0,4) -cne 'PKCX') { throw 'Invalid signature header.' }
        $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
        $cms.Decode([byte[]]$bytes[4..($bytes.Length-1)])
        $cms.CheckSignature($true)
        if ($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].DigestAlgorithm.Value -ne '2.16.840.1.101.3.4.2.1') {
            throw 'Expected one SHA256 signer.'
        }
        $signer = $cms.SignerInfos[0].Certificate
        if ($sig.SignerCertificate -and !$signer.Equals($sig.SignerCertificate)) { throw 'Inconsistent signature.' }
        return $signer
    } finally { $zip.Dispose() }
}

# Dot-sourcing loads validation functions only.
if ($MyInvocation.InvocationName -eq '.') { return }

if (!$CertPath) { $CertPath = Join-Path $PSScriptRoot 'NyxSparse.cer' }

function Set-NyxTrust([string]$DerBase64, [bool]$Remove) {
    # Pass only the checked public bytes and a fixed operation across UAC.
    $operation = if ($Remove) { 'Remove' } else { 'Add' }
    $code = @'
$ErrorActionPreference = 'Stop'
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String('CERT_DATA'))
$store = [Security.Cryptography.X509Certificates.X509Store]::new('TrustedPeople','LocalMachine')
try {
    $store.Open('ReadWrite')
    $store.OPERATION($cert)
} finally { $store.Close() }
'@
    $code = $code.Replace('CERT_DATA',$DerBase64).Replace('OPERATION',$operation)
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $process = Start-Process -FilePath "$PSHOME\powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList "-NoProfile -NonInteractive -EncodedCommand $encoded"
    if ($process.ExitCode -ne 0) { throw "TrustedPeople $operation failed." }
}

$raw = [IO.File]::ReadAllBytes((Get-Item -LiteralPath $CertPath).FullName)
if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($raw) -ne 'Cert') {
    throw 'Expected a public .cer certificate.'
}
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
Assert-NyxCertificate $cert -Removing:$Uninstall
$der = [Convert]::ToBase64String($cert.RawData)
$storePath = "Cert:\LocalMachine\TrustedPeople\$($cert.Thumbprint)"
$present = Test-Path -LiteralPath $storePath
if ($present -and [Convert]::ToBase64String((Get-Item -LiteralPath $storePath).RawData) -cne $der) {
    throw 'TrustedPeople certificate mismatch.'
}
Write-Host "$($cert.Subject) | $($cert.Thumbprint) | NotAfter $($cert.NotAfter)"
if (!$DryRun) {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::Is64BitProcess) { throw 'Use Windows PowerShell 5.1 x64.' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run without elevation.' }
}
if ($Uninstall) {
    Write-Host 'Будет удалён Nyx.Desktop текущего пользователя и указанный сертификат из TrustedPeople для всех пользователей ПК.'
    if ($DryRun -or (Read-Host 'Для удаления введите ДА') -cne 'ДА') { return }
    Get-AppxPackage -Name 'Nyx.Desktop' -Publisher 'CN=NyxLocalDev' | Remove-AppxPackage
    if ($present) { Set-NyxTrust $der $true }
    return
}

$InstallDir = (Get-Item -LiteralPath $InstallDir).FullName
if (!(Test-Path -LiteralPath (Join-Path $InstallDir 'Nyx.exe') -PathType Leaf)) { throw 'Nyx.exe not found.' }
if (!$MsixPath) { $MsixPath = Join-Path $InstallDir 'NyxSparse.msix' }
$path = (Get-Item -LiteralPath $MsixPath).FullName
$lock = [IO.File]::OpenRead($path)
try {
    $signer = Get-NyxSigner $path
    if ([Convert]::ToBase64String($signer.RawData) -cne $der) { throw 'MSIX signer does not match .cer.' }
    Write-Host "Подпись и EKU проверены. Nyx.Desktop -> $InstallDir"
    if ($DryRun) { return }
    if (!(Get-Command Add-AppxPackage).Parameters.ContainsKey('ExternalLocation')) { throw 'ExternalLocation unavailable.' }
    Write-Host 'Для доступа Eclipse к уведомлениям Windows нужен пакет Nyx.Desktop. ПК будет доверять подписи кода этим сертификатом для всех пользователей. Сверьте отпечаток с автором.'
    if ((Read-Host 'Для установки введите ДА') -cne 'ДА') { return }
    if (!$present) { Set-NyxTrust $der $false }
    try {
        $verified = Get-AuthenticodeSignature -LiteralPath $path
        if ($verified.Status -ne 'Valid' -or [Convert]::ToBase64String($verified.SignerCertificate.RawData) -cne $der) {
            throw "Windows signature check failed: $($verified.StatusMessage)"
        }
        Add-AppxPackage -Path $path -ExternalLocation $InstallDir -ForceUpdateFromAnyVersion -ForceApplicationShutdown -ErrorAction Stop
    } catch {
        if (!$present) { Write-Warning 'Сертификат добавлен. Для удаления запустите скрипт с -Uninstall.' }
        throw
    }
} finally { $lock.Dispose() }
