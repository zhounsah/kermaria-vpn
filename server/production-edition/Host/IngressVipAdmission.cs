using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Kermaria.Configuration;
using Microsoft.Win32.SafeHandles;

namespace Kermaria.ServerProduction;

internal sealed record IngressVipAdmissionScope(string Directory, string ClusterId, ulong Generation, string LocalNode, string VipSha256);

// The returned nonce is a point-in-time observation, not a lease held by the reader.
internal sealed class IngressVipAdmission : IDisposable
{
    private const string FileName = "ha-v1-ingress-vip.admission";
    private const long OwnerOffset = 4096;
    private const int HeaderLength = 56;
    private const int LockViolation = unchecked((int)0x80070021);
    private static readonly byte[] Magic = "KVIPADM1"u8.ToArray();
    private readonly FileStream file;
    private readonly object sync = new();
    private bool disposed;

    private IngressVipAdmission(FileStream file) => this.file = file;

    [StructLayout(LayoutKind.Sequential)]
    private struct LockOffset
    {
        public IntPtr Internal, InternalHigh;
        public uint Offset, OffsetHigh;
        public IntPtr Event;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LockFileEx(SafeFileHandle file, uint flags, uint reserved, uint length,
        uint lengthHigh, ref LockOffset offset);

    internal static string VipIdentity(string address, int prefixLength) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(
            FormattableString.Invariant($"kermaria-ingress-vip-ipv4-v1\n{address}/{prefixLength}"))));

    internal static IngressVipAdmission Publish(IngressVipAdmissionScope scope, bool machineOwned = true)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Ingress VIP admission requires Windows.");
        byte[] digest = ScopeDigest(scope);
        string path = AdmissionPath(scope);
        VerifyDirectory(scope.Directory, machineOwned);
        FileStream file = Open(path, machineOwned, create: true);
        try
        {
            VerifyStorage(scope.Directory, path, machineOwned);
            file.Lock(OwnerOffset, 1);
            try
            {
                VerifyStorage(scope.Directory, path, machineOwned);
                // Never overwrite a publication whose active byte is locked.
                Span<byte> marker = stackalloc byte[1];
                try { RandomAccess.Read(file.SafeFileHandle, marker, 0); }
                catch (IOException e) when (e.HResult == LockViolation)
                { throw new InvalidOperationException("An ingress VIP admission is already active.", e); }
                byte[] header = new byte[HeaderLength];
                Magic.CopyTo(header, 0);
                digest.CopyTo(header, 8);
                Guid.NewGuid().TryWriteBytes(header.AsSpan(40));
                RandomAccess.Write(file.SafeFileHandle, new byte[1], 0);
                RandomAccess.Write(file.SafeFileHandle, header, 1);
                file.SetLength(1 + HeaderLength);
                file.Flush(true);
                VerifyStorage(scope.Directory, path, machineOwned);
                file.Lock(0, 1);
            }
            finally { file.Unlock(OwnerOffset, 1); }
            return new IngressVipAdmission(file);
        }
        catch { file.Dispose(); throw; }
    }

    internal static Guid? ReadActivation(IngressVipAdmissionScope scope, bool machineOwned = true)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            byte[] digest = ScopeDigest(scope);
            string path = AdmissionPath(scope);
            VerifyDirectory(scope.Directory, machineOwned);
            using FileStream file = Open(path, machineOwned, create: false);
            VerifyStorage(scope.Directory, path, machineOwned);
            // Independent relay connections may observe concurrently. A shared
            // metadata lock excludes a publisher without making readers deny one another.
            var offset = new LockOffset { Offset = checked((uint)OwnerOffset) };
            if (!LockFileEx(file.SafeFileHandle, 1, 0, 1, 0, ref offset)) return null;
            VerifyStorage(scope.Directory, path, machineOwned);
            byte[] first = ReadHeader(file);
            if (!first.AsSpan(0, 8).SequenceEqual(Magic) ||
                !CryptographicOperations.FixedTimeEquals(first.AsSpan(8, 32), digest)) return null;
            Guid nonce = new(first.AsSpan(40, 16));
            if (nonce == Guid.Empty) return null;
            Span<byte> marker = stackalloc byte[1];
            try { RandomAccess.Read(file.SafeFileHandle, marker, 0); return null; }
            catch (IOException e) when (e.HResult == LockViolation) { }
            byte[] second = ReadHeader(file);
            VerifyStorage(scope.Directory, path, machineOwned);
            return CryptographicOperations.FixedTimeEquals(first, second) ? nonce : null;
        }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or
            InvalidOperationException or NotSupportedException or System.Security.SecurityException) { return null; }
    }

    public void Dispose()
    {
        lock (sync)
        {
            if (disposed) return;
            disposed = true;
            file.Dispose();
        }
    }

    private static byte[] ReadHeader(FileStream file)
    {
        if (file.Length != 1 + HeaderLength) throw new InvalidDataException("Invalid admission length.");
        byte[] header = new byte[HeaderLength];
        int read = 0;
        while (read < header.Length)
        {
            int count = RandomAccess.Read(file.SafeFileHandle, header.AsSpan(read), 1 + read);
            if (count == 0) throw new EndOfStreamException();
            read += count;
        }
        return header;
    }

    private static byte[] ScopeDigest(IngressVipAdmissionScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (string.IsNullOrWhiteSpace(scope.Directory) || !Path.IsPathFullyQualified(scope.Directory) ||
            !ValidId(scope.ClusterId) || !ValidId(scope.LocalNode) || scope.Generation == 0 || scope.Directory.Length > 32767 ||
            scope.VipSha256 is not { Length: 64 } || !scope.VipSha256.All(char.IsAsciiHexDigitLower))
            throw new ArgumentException("Invalid ingress VIP admission scope.", nameof(scope));
        using var buffer = new MemoryStream();
        using (var writer = new BinaryWriter(buffer, new UTF8Encoding(false, true), leaveOpen: true))
        {
            writer.Write("kermaria-ingress-vip-admission-v1");
            writer.Write(Path.TrimEndingDirectorySeparator(Path.GetFullPath(scope.Directory)).ToUpperInvariant());
            writer.Write(scope.ClusterId);
            writer.Write(scope.Generation);
            writer.Write(scope.LocalNode);
            writer.Write(scope.VipSha256);
        }
        return SHA256.HashData(buffer.ToArray());
    }

    private static string AdmissionPath(IngressVipAdmissionScope scope) => Path.Combine(scope.Directory, FileName);
    private static bool ValidId(string? value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    [SupportedOSPlatform("windows")]
    private static FileStream Open(string path, bool machineOwned, bool create)
    {
        if (!create) return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        FileSecurity acl;
        if (machineOwned) acl = StorageSecurity.CreateMachineCredentialSecurity();
        else
        {
            using var identity = WindowsIdentity.GetCurrent();
            var current = identity.User ?? throw new InvalidDataException("Storage owner unavailable.");
            acl = new FileSecurity();
            acl.SetOwner(current);
            acl.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { current, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
                acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }
        return new FileInfo(path).Create(FileMode.OpenOrCreate, FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Synchronize, FileShare.ReadWrite, 4096, FileOptions.WriteThrough, acl);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyDirectory(string directory, bool machineOwned)
    {
        StorageSecurity.Verify(directory, false);
        if (machineOwned) VerifyMachineAcl(new DirectoryInfo(directory).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyStorage(string directory, string path, bool machineOwned)
    {
        VerifyDirectory(directory, machineOwned);
        StorageSecurity.Verify(path, true);
        if (machineOwned) VerifyMachineAcl(new FileInfo(path).GetAccessControl());
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyMachineAcl(FileSystemSecurity acl)
    {
        static bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        if (!acl.AreAccessRulesProtected || acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !Trusted(owner) ||
            new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null)
            throw new InvalidDataException("Admission storage requires a protected machine ACL.");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && !Trusted((SecurityIdentifier)rule.IdentityReference) &&
                (rule.FileSystemRights & (FileSystemRights.Write | FileSystemRights.ReadData | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership)) != 0)
                throw new InvalidDataException("Untrusted admission storage access.");
    }
}
