#nullable enable
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.NativeVpn.WireGuard;

/// <summary>Charge une DLL locale vérifiée. Les pointeurs obtenus ne sont valides que jusqu'à Dispose.</summary>
public sealed class SecureWireGuardLibrary : IDisposable
{
    private const uint ReadControl = 0x00020000;
    private const uint ReadAttributes = 0x80;
    private const uint GenericRead = 0x80000000;
    private const uint ShareRead = 1;
    private const uint ShareWrite = 2;
    private const uint OpenExisting = 3;
    private const uint BackupSemantics = 0x02000000;
    private const uint OpenReparsePoint = 0x00200000;
    private const uint ReparsePoint = 0x400;
    private const uint DirectoryAttribute = 0x10;
    // Droits susceptibles de modifier le contenu, les noms, les ACL ou le propriétaire.
    private const uint DangerousAccess = 0xF00D0156;
    // Creating a new child cannot replace the already-open, locked next component;
    // deletion, metadata, ownership and ACL changes still fail closed.
    private const uint DangerousAncestorAccess = DangerousAccess & ~0x6u;
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier TrustedInstallerSid = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private readonly object gate = new();
    private readonly List<SafeFileHandle> locks;
    private IntPtr module;

    private SecureWireGuardLibrary(IntPtr module, List<SafeFileHandle> locks)
    {
        this.module = module;
        this.locks = locks;
    }

    /// <summary>Charge une DLL depuis un chemin DOS absolu local et vérifie son SHA-256 hexadécimal.</summary>
    public static SecureWireGuardLibrary Load(string absolutePath, string expectedSha256)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        ArgumentException.ThrowIfNullOrWhiteSpace(absolutePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedSha256);
        byte[] expected;
        try { expected = Convert.FromHexString(expectedSha256); }
        catch (FormatException ex) { throw new ArgumentException("SHA-256 hexadécimal invalide.", nameof(expectedSha256), ex); }
        if (expected.Length != 32) throw new ArgumentException("Le SHA-256 doit contenir 64 caractères hexadécimaux.", nameof(expectedSha256));

        // Refuser les chemins relatifs, UNC, NT, les flux alternatifs et les alias non canoniques.
        if (absolutePath.Length < 4 || !char.IsAsciiLetter(absolutePath[0]) ||
            absolutePath[1] != ':' || absolutePath[2] != '\\' ||
            absolutePath.AsSpan(3).Contains(':') || absolutePath.Contains('/') ||
            !string.Equals(Path.GetFullPath(absolutePath), absolutePath, StringComparison.OrdinalIgnoreCase) ||
            absolutePath.Split('\\').Skip(1).Any(p => p.Length == 0 || p.EndsWith('.') || p.EndsWith(' ')))
            throw new ArgumentException("Un chemin DOS absolu canonique est requis.", nameof(absolutePath));
        string root = absolutePath[..3];
        if (GetDriveTypeW(root) != 3) throw new SecurityException("Un volume local fixe est requis.");

        var handles = new List<SafeFileHandle>();
        IntPtr loaded = IntPtr.Zero;
        try
        {
            string[] parts = absolutePath[3..].Split('\\');
            string current = root;
            handles.Add(OpenAndVerify(current, true));
            for (int i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                handles.Add(OpenAndVerify(current, i != parts.Length - 1));
            }

            // Le handle de fichier interdit tout partage en écriture et suppression jusqu'à Dispose.
            using (var stream = new FileStream(handles[^1], FileAccess.Read, 4096, false))
            {
                byte[] actual = SHA256.HashData(stream);
                if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                    throw new SecurityException("L'empreinte SHA-256 de la DLL ne correspond pas.");
                // FileStream possède son handle : en conserver un duplicata verrouillé avant sa fermeture.
                if (!DuplicateHandle(GetCurrentProcess(), handles[^1], GetCurrentProcess(), out SafeFileHandle duplicate, 0, false, 2))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                handles[^1] = duplicate;
            }

            // Ne pas réutiliser silencieusement une image déjà chargée par un autre composant.
            if (GetModuleHandleW(absolutePath) != IntPtr.Zero)
                throw new SecurityException("La DLL est déjà chargée dans ce processus.");
            // Les dépendances natives ne sont recherchées que dans System32.
            loaded = NativeLibrary.Load(absolutePath, typeof(SecureWireGuardLibrary).Assembly, DllImportSearchPath.System32);
            return new SecureWireGuardLibrary(loaded, handles);
        }
        catch
        {
            if (loaded != IntPtr.Zero) NativeLibrary.Free(loaded);
            foreach (SafeFileHandle handle in handles) handle.Dispose();
            throw;
        }
    }

    /// <summary>Résout un symbole ; l'appelant doit synchroniser son utilisation avec Dispose.</summary>
    public IntPtr GetExport(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(module == IntPtr.Zero, this);
            return NativeLibrary.GetExport(module, name);
        }
    }

    public void Dispose()
    {
        lock (gate)
        {
            if (module == IntPtr.Zero) return;
            NativeLibrary.Free(module);
            module = IntPtr.Zero;
            foreach (SafeFileHandle handle in locks) handle.Dispose();
        }
    }

    private static SafeFileHandle OpenAndVerify(string path, bool directory)
    {
        // Les répertoires restent ouverts sans partage de suppression pour empêcher leur remplacement.
        // Le fichier n'autorise ni partage en écriture ni suppression, y compris pendant le chargement.
        SafeFileHandle handle = CreateFileW(path, ReadControl | ReadAttributes | (directory ? 0 : GenericRead),
            directory ? ShareRead | ShareWrite : ShareRead, IntPtr.Zero, OpenExisting,
            OpenReparsePoint | (directory ? BackupSemantics : 0), IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            handle.Dispose();
            throw new Win32Exception(error, $"Ouverture sécurisée impossible : {path}");
        }
        try
        {
            if (!GetFileInformationByHandle(handle, out ByHandleFileInformation info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if ((info.Attributes & ReparsePoint) != 0 || ((info.Attributes & DirectoryAttribute) != 0) != directory)
                throw new SecurityException($"Type de fichier ou point de réanalyse refusé : {path}");
            VerifyAcl(handle, path, directory);
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    private static void VerifyAcl(SafeFileHandle handle, string path, bool directory)
    {
        uint error = GetSecurityInfo(handle, 1, 0x00000005, out _, out _, out _, out _, out IntPtr descriptor);
        if (error != 0) throw new Win32Exception((int)error);
        try
        {
            uint length = GetSecurityDescriptorLength(descriptor);
            if (length == 0 || length > 1024 * 1024) throw new SecurityException("Descripteur de sécurité invalide.");
            byte[] bytes = new byte[length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var security = new RawSecurityDescriptor(bytes, 0);
            ValidateDescriptor(security, path, directory);
        }
        finally { LocalFree(descriptor); }
    }

    private static void ValidateDescriptor(RawSecurityDescriptor security, string path, bool directory)
    {
            if (!(Trusted(security.Owner) || (directory && security.Owner is not null && TrustedInstallerSid.Equals(security.Owner))) || (security.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 || security.DiscretionaryAcl is null)
                throw new SecurityException($"Propriétaire ou ACL non fiable : {path}");
            foreach (GenericAce ace in security.DiscretionaryAcl)
            {
                if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                if (ace is not CommonAce common || common.IsCallback)
                    throw new SecurityException($"ACE non prise en charge : {path}");
                if (common.AceQualifier == AceQualifier.AccessDenied) continue;
                if (common.AceQualifier != AceQualifier.AccessAllowed ||
                    (!(Trusted(common.SecurityIdentifier) || (directory && TrustedInstallerSid.Equals(common.SecurityIdentifier))) &&
                     ((uint)common.AccessMask & (directory ? DangerousAncestorAccess : DangerousAccess)) != 0))
                    throw new SecurityException($"ACL autorisant une écriture non privilégiée : {path}");
            }
    }

    private static bool Trusted(SecurityIdentifier? sid) => sid is not null && (sid.Equals(SystemSid) || sid.Equals(AdministratorsSid));

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out ByHandleFileInformation information);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint information, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveTypeW(string root);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string moduleName);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, SafeFileHandle source, IntPtr targetProcess, out SafeFileHandle target, uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);
}
