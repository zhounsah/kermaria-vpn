using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Vérifie la signature primaire et compare le certificat du signataire validé à un pin explicite.
internal static class UpdatePackageAuthenticode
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
    [StructLayout(LayoutKind.Sequential)]
    private struct SignatureSettings { public uint Size, Index, Flags, SecondaryCount, VerifiedIndex; public IntPtr Policy; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificatePrefix { public uint Size; public IntPtr Certificate; }
    [StructLayout(LayoutKind.Sequential)]
    private struct CertificateContextPrefix { public uint Encoding; public IntPtr Encoded; public uint EncodedLength; }
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index, bool counterSigner, uint counterIndex);
    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);
    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
    private static extern int WinVerifyTrust(IntPtr window, [In] ref Guid action, ref TrustData data);

    internal static void Verify(string path, FileStream lockedFile, string signerSha256)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        if (!Path.IsPathFullyQualified(path) || lockedFile.SafeFileHandle.IsInvalid || lockedFile.SafeFileHandle.IsClosed)
            throw new InvalidDataException("Fichier de signature invalide");
        if (signerSha256 is null || signerSha256.Length != 64 || !signerSha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Empreinte du signataire absente ou invalide");
        var file = new FileInfoNative { Size = (uint)Marshal.SizeOf<FileInfoNative>(), Path = path, File = lockedFile.SafeFileHandle.DangerousGetHandle() };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoNative>());
        var settingsPointer = Marshal.AllocHGlobal(Marshal.SizeOf<SignatureSettings>());
        Marshal.StructureToPtr(new SignatureSettings { Size = (uint)Marshal.SizeOf<SignatureSettings>(), Index = 0, Flags = 1 }, settingsPointer, false);
        bool initialized = false;
        try
        {
            Marshal.StructureToPtr(file, pointer, false); initialized = true;
            var data = new TrustData { Size = (uint)Marshal.SizeOf<TrustData>(), UiChoice = 2, Revocation = 1,
                UnionChoice = 1, FileInfo = pointer, StateAction = 1, ProviderFlags = 0x80, SignatureSettings = settingsPointer };
            var action = Action;
            int result;
            try {
                result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                if (result != 0) throw new InvalidDataException($"Signature Authenticode refusée (0x{result:X8})");
                var settings = Marshal.PtrToStructure<SignatureSettings>(settingsPointer);
                if (settings.VerifiedIndex != 0 || data.StateData == IntPtr.Zero) throw new InvalidDataException("Signature primaire non vérifiée");
                var provider = WTHelperProvDataFromStateData(data.StateData);
                var signer = provider == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(provider, 0, false, 0);
                var certPointer = signer == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(signer, 0);
                if (certPointer == IntPtr.Zero) throw new InvalidDataException("Signataire Authenticode indisponible");
                var providerCert = Marshal.PtrToStructure<ProviderCertificatePrefix>(certPointer);
                if (providerCert.Certificate == IntPtr.Zero) throw new InvalidDataException("Certificat de signature absent");
                var context = Marshal.PtrToStructure<CertificateContextPrefix>(providerCert.Certificate);
                if (context.Encoded == IntPtr.Zero || context.EncodedLength is 0 or > 65536) throw new InvalidDataException("Certificat de signature invalide");
                var der = new byte[context.EncodedLength]; Marshal.Copy(context.Encoded, der, 0, der.Length);
                using var certificate = X509CertificateLoader.LoadCertificate(der);
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), Convert.FromHexString(signerSha256)))
                    throw new InvalidDataException("Signataire Authenticode non autorisé");
                if (!certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(e => e.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == "1.3.6.1.5.5.7.3.3")))
                    throw new InvalidDataException("Usage de signature de code absent");
                using var chain = new X509Chain();
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));
                chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
                chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
                var extras = new List<X509Certificate2>();
                try
                {
                    for (uint i = 1; i <= 16; i++)
                    {
                        var p = WTHelperGetProvCertFromChain(signer, i);
                        if (p == IntPtr.Zero) break;
                        var c = Marshal.PtrToStructure<ProviderCertificatePrefix>(p);
                        if (c.Certificate == IntPtr.Zero) throw new InvalidDataException("Chaîne Authenticode invalide");
                        var ctx = Marshal.PtrToStructure<CertificateContextPrefix>(c.Certificate);
                        if (ctx.Encoded == IntPtr.Zero || ctx.EncodedLength is 0 or > 65536) throw new InvalidDataException("Chaîne Authenticode invalide");
                        var encoded = new byte[ctx.EncodedLength]; Marshal.Copy(ctx.Encoded, encoded, 0, encoded.Length);
                        var extra = X509CertificateLoader.LoadCertificate(encoded); extras.Add(extra); chain.ChainPolicy.ExtraStore.Add(extra);
                        if (i == 16) throw new InvalidDataException("Chaîne Authenticode trop longue");
                    }
                    if (!chain.Build(certificate)) throw new InvalidDataException("Chaîne de signature ou révocation indisponible");
                }
                finally { foreach (var extra in extras) extra.Dispose(); }
            }
            finally { data.StateAction = 2; _ = WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
        }
        finally { if (initialized) Marshal.DestroyStructure<FileInfoNative>(pointer); Marshal.FreeHGlobal(pointer); Marshal.FreeHGlobal(settingsPointer); }
    }
}
