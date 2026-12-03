param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Sha256)
$ErrorActionPreference = 'Stop'
if ($Sha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid digest' }
$bytes = [IO.File]::ReadAllBytes($Path)
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $Sha256) { throw 'File changed' }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AuditSignatureWinTrust {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FileInfo { public uint Size; public string FilePath; public IntPtr File, Subject; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TrustData {
        public uint Size; public IntPtr Policy, Sip; public uint Ui, Revocation, Choice;
        public IntPtr File; public uint StateAction; public IntPtr StateData, Url;
        public uint Flags, UiContext; public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
    static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
    public static int Verify(string path) {
        var file = new FileInfo { Size=(uint)Marshal.SizeOf<FileInfo>(), FilePath=path };
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        try {
            Marshal.StructureToPtr(file, ptr, false);
            var data = new TrustData { Size=(uint)Marshal.SizeOf<TrustData>(), Ui=2,
                Revocation=1, Choice=1, File=ptr, Flags=0x80 };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        } finally { Marshal.DestroyStructure<FileInfo>(ptr); Marshal.FreeHGlobal(ptr); }
    }
}
'@
if ([AuditSignatureWinTrust]::Verify($Path) -ne 0) { throw 'WinVerifyTrust refused signature or revocation' }
$signature = Get-AuthenticodeSignature -LiteralPath $Path
if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
    $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') { throw 'Authenticode signer refused' }
$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chain.ChainPolicy.RevocationFlag = [Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
    [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    if (-not $chain.Build($signature.SignerCertificate) -or $chain.ChainStatus.Count -ne 0) { throw 'Online certificate chain refused' }
    $pe = [BitConverter]::ToInt32($bytes, 60); $opt = $pe + 24
    $magic = [BitConverter]::ToUInt16($bytes, $opt)
    if ($magic -eq 0x20b) { $directory = $opt + 112 } elseif ($magic -eq 0x10b) { $directory = $opt + 96 } else { throw 'Invalid PE' }
    $offset = [BitConverter]::ToUInt32($bytes, $directory + 32)
    $size = [BitConverter]::ToUInt32($bytes, $directory + 36)
    if ($offset -lt 1 -or $size -lt 9 -or [long]$offset + $size -gt $bytes.Length) { throw 'Invalid certificate table' }
    $length = [BitConverter]::ToUInt32($bytes, $offset)
    if ($length -ne $size -or [BitConverter]::ToUInt16($bytes, $offset + 4) -ne 0x200 -or
        [BitConverter]::ToUInt16($bytes, $offset + 6) -ne 2) { throw 'Unsupported certificate table' }
    Add-Type -AssemblyName System.Security.Cryptography.Pkcs
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode($bytes[($offset + 8)..($offset + $length - 1)])
    if ($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate -or
        $cms.SignerInfos[0].Certificate.Thumbprint -cne $signature.SignerCertificate.Thumbprint) { throw 'CMS signer mismatch' }
    if ($cms.SignerInfos[0].CounterSignerInfos.Count -ne 0 -or
        @($cms.SignerInfos[0].UnsignedAttributes | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.2.4.1' }).Count -ne 0) {
        throw 'Multiple or nested signers refused'
    }
    $cms.CheckSignature($true)
    $certificates = @($chain.ChainElements | ForEach-Object { [Convert]::ToBase64String($_.Certificate.RawData) })
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($Path))).ToLowerInvariant() -cne $Sha256) { throw 'File changed' }
    [ordered]@{ sha256=$Sha256; certificates=$certificates; signer=[Convert]::ToBase64String($cms.SignerInfos[0].Certificate.RawData) } | ConvertTo-Json -Depth 4 -Compress
} finally { $chain.Dispose() }
