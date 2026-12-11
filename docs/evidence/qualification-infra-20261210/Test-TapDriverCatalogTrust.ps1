param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class TapCatalogTrust
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint Size, Version;
        public string CatalogPath, MemberTag, MemberPath;
        public IntPtr MemberHandle, CalculatedHash;
        public uint CalculatedHashSize;
        public IntPtr CatalogContext, CatalogAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallback, SipClient;
        public uint NoUi, Revocation, CatalogChoice;
        public IntPtr Catalog;
        public uint StateAction;
        public IntPtr StateData, Url;
        public uint ProviderFlags, UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, ref Guid action, string algorithm, IntPtr policy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref uint size, [Out] byte[] digest, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

    public static string Verify(string catalog, string member)
    {
        Guid action = new Guid("f750e6c3-38ee-11d1-85e5-00c04fc295ee");
        IntPtr admin;
        if (!CryptCATAdminAcquireContext2(out admin, ref action, "SHA256", IntPtr.Zero, 0))
            throw new System.ComponentModel.Win32Exception();
        try
        {
            using (var stream = File.Open(member, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                uint size = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, stream.SafeFileHandle, ref size, null, 0) || size != 32)
                    throw new System.ComponentModel.Win32Exception();
                var digest = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, stream.SafeFileHandle, ref size, digest, 0) || size != 32)
                    throw new System.ComponentModel.Win32Exception();
                var info = new CatalogInfo {
                    Size = (uint)Marshal.SizeOf<CatalogInfo>(), CatalogPath = catalog,
                    MemberTag = BitConverter.ToString(digest).Replace("-", ""),
                    MemberPath = member, MemberHandle = stream.SafeFileHandle.DangerousGetHandle(), CatalogAdmin = admin
                };
                var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<CatalogInfo>());
                bool initialized = false;
                try
                {
                    Marshal.StructureToPtr(info, pointer, false);
                    initialized = true;
                    var data = new TrustData {
                        Size = (uint)Marshal.SizeOf<TrustData>(), NoUi = 2, Revocation = 1,
                        CatalogChoice = 2, Catalog = pointer, StateAction = 1,
                        ProviderFlags = 0x80 // WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT. No cache-only or timestamp override.
                    };
                    try { return "0x" + WinVerifyTrust(new IntPtr(-1), ref action, ref data).ToString("X8"); }
                    finally { data.StateAction = 2; WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
                }
                finally
                {
                    if (initialized) Marshal.DestroyStructure<CatalogInfo>(pointer);
                    Marshal.FreeHGlobal(pointer);
                }
            }
        }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }
}
'@
$catalog = (Resolve-Path -LiteralPath (Join-Path $Directory 'tap0901.cat')).Path
$results = foreach ($name in 'tap0901.sys', 'OemVista.inf') {
    $member = (Resolve-Path -LiteralPath (Join-Path $Directory $name)).Path
    [pscustomobject]@{
        Name = $name
        SHA256 = (Get-FileHash -LiteralPath $member).Hash
        DriverActionVerify = [TapCatalogTrust]::Verify($catalog, $member)
    }
}
[pscustomobject]@{
    At = [datetimeoffset]::Now.ToString('o')
    CatalogSHA256 = (Get-FileHash -LiteralPath $catalog).Hash
    Entries = @($results)
} | ConvertTo-Json -Depth 4
