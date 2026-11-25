using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Kermaria.Configuration;

// Each line is lowercase SHA256(previous digest || payload), ':', canonical
// base64 payload and LF. The first previous digest is 32 zero bytes.
// A valid older prefix cannot be distinguished from the latest journal without
// an independently protected monotonic checkpoint.
internal static class HaRoleJournal
{
    private const int MaxPayload = 8192;
    private const int MaxJournal = 8 * 1024 * 1024;

    internal static void Initialize(string path, byte[] initial, bool machineOwned)
    {
        ValidatePayload(initial);
        VerifyDirectory(path, machineOwned);
        using var file = Create(path, machineOwned);
        VerifyFile(path, machineOwned);
        byte[] line = Encode(new byte[32], (byte[])initial.Clone(), out _);
        file.Write(line);
        file.Flush(true);
        VerifyDirectory(path, machineOwned);
        VerifyFile(path, machineOwned);
    }

    internal static Session Open(string path, bool machineOwned)
    {
        VerifyDirectory(path, machineOwned);
        VerifyFile(path, machineOwned);
        var file = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.WriteThrough);
        try
        {
            VerifyDirectory(path, machineOwned);
            VerifyFile(path, machineOwned);
            return new Session(file);
        }
        catch { file.Dispose(); throw; }
    }

    internal static FileStream LockPermit(string path, bool machineOwned)
    {
        VerifyDirectory(path, machineOwned);
        if (File.Exists(path)) VerifyFile(path, machineOwned);
        var file = Create(path, machineOwned, FileMode.OpenOrCreate);
        try
        {
            VerifyDirectory(path, machineOwned);
            VerifyFile(path, machineOwned);
            if (file.Length != 0) throw new InvalidDataException("Permit sentinel must be empty");
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    internal static void VerifyDirectory(string path, bool machineOwned)
    {
        if (!Path.IsPathFullyQualified(path)) throw new InvalidDataException("Absolute journal path required");
        string directory = Path.GetDirectoryName(path) ?? throw new InvalidDataException("Journal directory required");
        StorageSecurity.Verify(directory, false);
        if (machineOwned && OperatingSystem.IsWindows() && !StorageSecurity.HasCommonMachineOwner(directory))
            throw new InvalidDataException("Journal directory requires a common machine owner");
    }

    private static void VerifyFile(string path, bool machineOwned)
    {
        StorageSecurity.Verify(path, true);
        if (machineOwned && OperatingSystem.IsWindows() && !StorageSecurity.HasCommonMachineOwner(path))
            throw new InvalidDataException("Journal requires a common machine owner");
    }

    private static FileStream Create(string path, bool machineOwned, FileMode mode = FileMode.CreateNew)
    {
        if (OperatingSystem.IsWindows())
        {
            FileSecurity acl;
            if (machineOwned) acl = StorageSecurity.CreateMachineCredentialSecurity();
            else
            {
                using var identity = WindowsIdentity.GetCurrent();
                var current = identity.User ?? throw new InvalidDataException("Storage owner unavailable");
                acl = new FileSecurity();
                acl.SetOwner(current);
                acl.SetAccessRuleProtection(true, false);
                foreach (var sid in new[] { current, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null) })
                    acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            return new FileInfo(path).Create(mode, FileSystemRights.FullControl, FileShare.None, 4096, FileOptions.WriteThrough, acl);
        }
        return new FileStream(path, new FileStreamOptions { Mode = mode, Access = FileAccess.ReadWrite, Share = FileShare.None, Options = FileOptions.WriteThrough, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite });
    }

    private static void ValidatePayload(byte[] payload)
    {
        if (payload is null || payload.Length is < 1 or > MaxPayload) throw new InvalidDataException("Invalid journal payload length");
    }

    private static byte[] Encode(byte[] previous, byte[] payload, out byte[] digest)
    {
        byte[] input = new byte[previous.Length + payload.Length];
        previous.CopyTo(input, 0);
        payload.CopyTo(input, previous.Length);
        digest = SHA256.HashData(input);
        return Encoding.ASCII.GetBytes(Convert.ToHexStringLower(digest) + ":" + Convert.ToBase64String(payload) + "\n");
    }

    internal sealed class Session : IDisposable
    {
        private readonly FileStream file;
        private readonly List<byte[]> records = new();
        private byte[] digest = new byte[32];
        private bool unusable;

        internal IReadOnlyList<byte[]> Records => records.Select(record => (byte[])record.Clone()).ToArray();

        internal Session(FileStream file)
        {
            this.file = file;
            if (file.Length is < 1 or > MaxJournal) throw new InvalidDataException("Invalid journal length");
            byte[] contents = new byte[checked((int)file.Length)];
            file.ReadExactly(contents);
            int start = 0;
            for (int i = 0; i < contents.Length; i++)
            {
                if (contents[i] != (byte)'\n') continue;
                ReadLine(contents.AsSpan(start, i - start));
                start = i + 1;
            }
            if (start != contents.Length || records.Count == 0) throw new InvalidDataException("Incomplete journal");
        }

        private void ReadLine(ReadOnlySpan<byte> line)
        {
            if (line.Length < 69 || line.Length > 65 + ((MaxPayload + 2) / 3 * 4) || line[64] != (byte)':')
                throw new InvalidDataException("Invalid journal line");
            for (int i = 0; i < 64; i++)
                if (!((line[i] >= (byte)'0' && line[i] <= (byte)'9') || (line[i] >= (byte)'a' && line[i] <= (byte)'f')))
                    throw new InvalidDataException("Invalid journal digest");
            string encoded = Encoding.ASCII.GetString(line[65..]);
            byte[] payload;
            try { payload = Convert.FromBase64String(encoded); }
            catch (FormatException e) { throw new InvalidDataException("Invalid journal payload encoding", e); }
            ValidatePayload(payload);
            if (Convert.ToBase64String(payload) != encoded) throw new InvalidDataException("Noncanonical journal payload");
            byte[] expectedLine = Encode(digest, payload, out byte[] next);
            if (!line.SequenceEqual(expectedLine.AsSpan(0, expectedLine.Length - 1))) throw new InvalidDataException("Journal digest mismatch");
            digest = next;
            records.Add(payload);
        }

        internal void Append(byte[] payload)
        {
            if (unusable) throw new ObjectDisposedException(nameof(Session));
            ValidatePayload(payload);
            byte[] copy = (byte[])payload.Clone();
            byte[] line = Encode(digest, copy, out byte[] next);
            if (file.Length + line.Length > MaxJournal) throw new InvalidDataException("Journal size limit exceeded");
            try
            {
                file.Write(line);
                file.Flush(true);
                digest = next;
                records.Add(copy);
            }
            catch { unusable = true; file.Dispose(); throw; }
        }

        public void Dispose() { unusable = true; file.Dispose(); }
    }
}
