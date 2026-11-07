using System.Runtime.InteropServices;

namespace Kermaria.Update;

// Windows trust validation only; an allowlisted signer policy is still required before installation.
internal static class Authenticode
{
    private static readonly Guid Action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfoNative { public uint Size; public string Path; public IntPtr File; public IntPtr Subject; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TrustData
    {
        public uint Size; public IntPtr Policy, Sip; public uint UiChoice, Revocation, UnionChoice;
        public IntPtr FileInfo; public uint StateAction; public IntPtr StateData, Url; public uint ProviderFlags, UiContext;
        public IntPtr SignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern int WinVerifyTrust(IntPtr window, [In] ref Guid action, ref TrustData data);

    internal static void Verify(string path, FileStream lockedFile)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!Path.IsPathFullyQualified(path) || lockedFile.SafeFileHandle.IsInvalid || lockedFile.SafeFileHandle.IsClosed)
            throw new InvalidDataException("Fichier de signature invalide");
        var file = new FileInfoNative { Size = (uint)Marshal.SizeOf<FileInfoNative>(), Path = path, File = lockedFile.SafeFileHandle.DangerousGetHandle() };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoNative>());
        bool initialized = false;
        try
        {
            Marshal.StructureToPtr(file, pointer, false); initialized = true;
            var data = new TrustData { Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2, Revocation = 1,
                UnionChoice = 1, FileInfo = pointer, StateAction = 1, ProviderFlags = 0x80 };
            var action = Action;
            int result;
            try { result = WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
            finally { data.StateAction = 2; _ = WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
            if (result != 0) throw new InvalidDataException($"Signature Authenticode refusée (0x{result:X8})");
        }
        finally { if (initialized) Marshal.DestroyStructure<FileInfoNative>(pointer); Marshal.FreeHGlobal(pointer); }
    }
}
