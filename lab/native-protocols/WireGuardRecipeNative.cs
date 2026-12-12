using System;
using System.ComponentModel;
using System.Collections.Generic;
using Microsoft.Win32.SafeHandles;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;

// Recipe helper. Never returns raw configuration or keys.
public static class WireGuardRecipeNative
{
    // Only the stage is exposed to the operator, never native errors, paths or configuration.
    public sealed class ObservationException : Exception
    {
        public string Code { get; }
        public ObservationException(string code) : base(code) { Code = code; }
    }
    public sealed class Sample
    {
        public string PeerSha256 { get; set; }
        public ulong Tx { get; set; }
        public ulong Rx { get; set; }
        public DateTime? LastHandshakeUtc { get; set; }
        public uint InterfaceIndex { get; set; }
        public ulong InterfaceLuid { get; set; }
        public uint DriverVersion { get; set; }
    }

    public static Sample Parse(byte[] buffer, uint size, uint index, byte[] expectedPeerIp)
    {
        if (buffer == null || size < 216 || size > buffer.Length || index == 0 ||
            BitConverter.ToUInt32(buffer, 72) != 1 || (BitConverter.ToUInt32(buffer, 80) & 1) == 0)
            throw new InvalidDataException("Invalid WireGuard peer response.");
        uint count = BitConverter.ToUInt32(buffer, 208);
        if (count != 1 || size != 240 || expectedPeerIp == null || expectedPeerIp.Length != 4 ||
            BitConverter.ToUInt16(buffer, 232) != 2 || buffer[234] != 32 || BitConverter.ToUInt32(buffer, 236) != 0)
            throw new InvalidDataException("Invalid peer host prefix.");
        for (int i = 0; i < 4; i++) if (buffer[216 + i] != expectedPeerIp[i])
            throw new InvalidDataException("Peer host prefix differs.");
        byte[] key = new byte[32];
        try
        {
            Buffer.BlockCopy(buffer, 88, key, 0, 32);
            bool nonzero = false; foreach (byte value in key) nonzero |= value != 0;
            if (!nonzero) throw new InvalidDataException("Missing peer key.");
            string hash; using (var sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(key)).Replace("-", "");
            ulong filetime = BitConverter.ToUInt64(buffer, 200);
            DateTime? handshake = null;
            if (filetime != 0)
            {
                if (filetime > long.MaxValue) throw new InvalidDataException("Invalid handshake timestamp.");
                try { handshake = DateTime.FromFileTimeUtc((long)filetime); }
                catch (ArgumentOutOfRangeException) { throw new InvalidDataException("Invalid handshake timestamp."); }
            }
            return new Sample { PeerSha256 = hash, Tx = BitConverter.ToUInt64(buffer, 184),
                Rx = BitConverter.ToUInt64(buffer, 192), LastHandshakeUtc = handshake, InterfaceIndex = index };
        }
        finally { Array.Clear(key, 0, key.Length); }
    }

    // Called only on Maxwell's authorized target. Opens an existing adapter; never creates or configures one.
    public static Sample Read(string dllPath, string expectedHash, string adapterName, uint expectedIndex, byte[] expectedPeerIp)
    {
        IntPtr module = IntPtr.Zero, adapter = IntPtr.Zero, nativeBuffer = IntPtr.Zero;
        var directories = new List<SafeFileHandle>();
        byte[] buffer = new byte[216 + 256 * 24];
        string stage = "wireguard_scope_invalid";
        try
        {
            if (dllPath == null || dllPath.Length < 4 || !Char.IsLetter(dllPath[0]) || dllPath[1] != ':' || dllPath[2] != '\\' ||
                dllPath.IndexOf(':', 3) >= 0 || dllPath.IndexOf('/') >= 0 ||
                !String.Equals(Path.GetFullPath(dllPath), dllPath, StringComparison.OrdinalIgnoreCase) ||
                GetDriveTypeW(dllPath.Substring(0, 3)) != 3 || expectedHash == null || expectedHash.Length != 64 ||
                String.IsNullOrWhiteSpace(adapterName) || expectedIndex == 0) throw new ArgumentException("Invalid scope.");
            stage = "wireguard_dll_file_unavailable";
            string root = dllPath.Substring(0, 3); directories.Add(OpenPinned(root, true));
            string[] parts = dllPath.Substring(3).Split('\\'); string current = root;
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i].Length == 0 || parts[i].EndsWith(".") || parts[i].EndsWith(" ")) throw new ArgumentException("Invalid path component.");
                current = Path.Combine(current, parts[i]);
                if (i < parts.Length - 1) directories.Add(OpenPinned(current, true));
            }
            // The final file and its ancestors stay locked without delete sharing across loading and query.
            using (var handle = OpenPinned(dllPath, false))
            using (var stream = new FileStream(handle, FileAccess.Read, 4096, false))
            {
                stage = "wireguard_dll_hash_check_failed";
                string hash; using (var sha = SHA256.Create()) hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
                if (!String.Equals(hash, expectedHash, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("DLL hash mismatch.");
                stage = "wireguard_dll_load_failed";
                module = LoadLibraryExW(dllPath, IntPtr.Zero, 0x00000800);
                if (module == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                stage = "wireguard_dll_exports_unavailable";
                var open = Export<Open>(module, "WireGuardOpenAdapter");
                var close = Export<Close>(module, "WireGuardCloseAdapter");
                var luid = Export<Luid>(module, "WireGuardGetAdapterLUID");
                var get = Export<Get>(module, "WireGuardGetConfiguration");
                var version = Export<Version>(module, "WireGuardGetRunningDriverVersion");
                stage = "wireguard_running_driver_unavailable";
                uint driver = version();
                if (driver == 0) throw new InvalidDataException("Running WireGuardNT version unavailable.");
                stage = "wireguard_adapter_open_failed";
                adapter = open(adapterName);
                if (adapter == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    stage = "wireguard_interface_identity_unavailable_or_mismatch";
                    ulong value; luid(adapter, out value); uint index;
                    uint error = ConvertInterfaceLuidToIndex(ref value, out index);
                    if (error != 0 || index != expectedIndex) throw new InvalidDataException("Interface identity differs.");
                    nativeBuffer = Marshal.AllocHGlobal(buffer.Length);
                    Marshal.Copy(buffer, 0, nativeBuffer, buffer.Length);
                    uint size = (uint)buffer.Length;
                    stage = "wireguard_peer_query_failed";
                    if (!get(adapter, nativeBuffer, ref size)) throw new Win32Exception(Marshal.GetLastWin32Error());
                    stage = "wireguard_peer_response_invalid";
                    if (size > buffer.Length) throw new InvalidDataException("Driver response too large.");
                    Marshal.Copy(nativeBuffer, buffer, 0, checked((int)size));
                    var sample = Parse(buffer, size, index, expectedPeerIp); sample.DriverVersion = driver; sample.InterfaceLuid = value; return sample;
                }
                finally { close(adapter); adapter = IntPtr.Zero; }
            }
        }
        catch (Exception) { throw new ObservationException(stage); }
        finally
        {
            Array.Clear(buffer, 0, buffer.Length);
            try
            {
                if (nativeBuffer != IntPtr.Zero)
                {
                    try { Marshal.Copy(buffer, 0, nativeBuffer, buffer.Length); }
                    finally { Marshal.FreeHGlobal(nativeBuffer); }
                }
            }
            finally
            {
                if (module != IntPtr.Zero) FreeLibrary(module);
                foreach (var directory in directories) directory.Dispose();
            }
        }
    }
    private static SafeFileHandle OpenPinned(string path, bool directory)
    {
        uint access = directory ? 0x80U : 0x80000080U;
        var handle = CreateFileW(path, access, directory ? 3U : 1U, IntPtr.Zero, 3, 0x00200000U | (directory ? 0x02000000U : 0), IntPtr.Zero);
        if (handle.IsInvalid) { int error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
        FileInformation info;
        if (!GetFileInformationByHandle(handle, out info)) { int error = Marshal.GetLastWin32Error(); handle.Dispose(); throw new Win32Exception(error); }
        if ((info.Attributes & 0x400) != 0 || ((info.Attributes & 0x10) != 0) != directory)
        { handle.Dispose(); throw new InvalidDataException("Invalid or reparse path component."); }
        return handle;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern uint GetDriveTypeW(string root);
    public sealed class LedgerSample
    {
        public string LeaseIdSha256 { get; set; }
        public string State { get; set; }
    }
    private static string Sha(byte[] bytes)
    { using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", ""); }
    private static byte[] ReadBounded(string path, long maximum)
    {
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            if (stream.Length <= 0 || stream.Length > maximum) throw new InvalidDataException("Invalid ledger size.");
            byte[] data = new byte[checked((int)stream.Length)]; int offset = 0;
            while (offset < data.Length) { int n = stream.Read(data, offset, data.Length - offset); if (n == 0) throw new EndOfStreamException(); offset += n; }
            return data;
        }
    }
    // The host writes anchor then ledger. Only a stable, matching pair can supply a sample.
    public static LedgerSample ReadLedger(string root, string phase, string leaseHash, string peerHash,
        string adapterGuid, string localIp, string peerIp, ulong expectedLuid)
    {
        if (!Path.IsPathRooted(root)) throw new ArgumentException("State root must be absolute.");
        for (int attempt = 0; attempt < 5; attempt++)
        {
            byte[] before = null, after = null, ledger = null;
            try
            {
                before = ReadBounded(Path.Combine(root, "host-anchor.json"), 65536);
                ledger = ReadBounded(Path.Combine(root, "host-ledger.json"), 32 * 1024 * 1024);
                after = ReadBounded(Path.Combine(root, "host-anchor.json"), 65536);
                if (!String.Equals(Sha(before), Sha(after), StringComparison.Ordinal)) { Thread.Sleep(100); continue; }
                return ParseLedger(before, ledger, phase, leaseHash, peerHash, adapterGuid, localIp, peerIp, expectedLuid);
            }
            catch (InvalidDataException) when (attempt < 4) { Thread.Sleep(100); }
            finally { if (before != null) Array.Clear(before, 0, before.Length); if (after != null) Array.Clear(after, 0, after.Length); if (ledger != null) Array.Clear(ledger, 0, ledger.Length); }
        }
        throw new InvalidDataException("No consistent host ledger sample.");
    }
    public static LedgerSample ParseLedger(byte[] anchorBytes, byte[] ledgerBytes, string phase, string leaseHash,
        string peerHash, string adapterGuid, string localIp, string peerIp, ulong expectedLuid)
    {
        using (var a = JsonDocument.Parse(anchorBytes))
        using (var d = JsonDocument.Parse(ledgerBytes))
        {
            var anchor = a.RootElement; var doc = d.RootElement;
            if (doc.GetProperty("schema").GetString() != "kermaria-native-host-ledger-v1" ||
                anchor.GetProperty("identity").GetString() != doc.GetProperty("identity").GetString() ||
                anchor.GetProperty("configDigest").GetString() != doc.GetProperty("configDigest").GetString() ||
                anchor.GetProperty("epoch").GetInt64() != doc.GetProperty("epoch").GetInt64() ||
                anchor.GetProperty("sequence").GetInt64() != doc.GetProperty("sequence").GetInt64() ||
                !String.Equals(anchor.GetProperty("digest").GetString(), Sha(ledgerBytes), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Host ledger pair inconsistent.");
            int unclosed = 0; bool closed = false; LedgerSample result = null;
            foreach (var lease in doc.GetProperty("leases").EnumerateArray())
            {
                string state = lease.GetProperty("state").GetString();
                string id = lease.GetProperty("leaseId").GetString();
                Guid idValue; if (!Guid.TryParse(id, out idValue) || idValue == Guid.Empty) throw new InvalidDataException("Lease identity invalid.");
                string idHash = Sha(System.Text.Encoding.UTF8.GetBytes(idValue.ToString("D")));
                if (state == "closed") { if (idHash == leaseHash) closed = true; continue; }
                unclosed++;
                if (phase != "Active") continue;
                var context = lease.GetProperty("context"); var proof = lease.GetProperty("proof");
                Guid proofGuid;
                if (state != "active" || context.GetProperty("leaseId").GetGuid() != idValue ||
                    proof.GetProperty("leaseId").GetGuid() != idValue || expectedLuid == 0 ||
                    proof.GetProperty("interfaceLuid").GetUInt64() != expectedLuid || context.GetProperty("protocol").GetString() != "wireguard" ||
                    context.GetProperty("expiresAt").GetDateTimeOffset() <= DateTimeOffset.UtcNow ||
                    proof.GetProperty("protocol").GetString() != "wireguard" ||
                    !proof.GetProperty("authenticated").GetBoolean() || !proof.GetProperty("createdAfterStage").GetBoolean() ||
                    !Guid.TryParse(proof.GetProperty("interfaceGuid").GetString(), out proofGuid) ||
                    !String.Equals(proofGuid.ToString("D"), adapterGuid, StringComparison.OrdinalIgnoreCase) ||
                    proof.GetProperty("clientIp").GetString() != peerIp || proof.GetProperty("peerIp").GetString() != localIp ||
                    !String.Equals(proof.GetProperty("actualCryptoIdentity").GetString(), "wireguard-public-key-sha256:" + peerHash, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Active lease does not match the observed peer.");
                result = new LedgerSample { LeaseIdSha256 = idHash, State = state };
            }
            if (phase == "Baseline" && unclosed == 0) return new LedgerSample { State = "idle" };
            if (phase == "Active" && unclosed == 1 && result != null) return result;
            if (phase == "Closed" && unclosed == 0 && closed) return new LedgerSample { State = "closed", LeaseIdSha256 = leaseHash };
            throw new InvalidDataException("Host lease state differs.");
        }
    }
    public static uint PipeServerPid(Microsoft.Win32.SafeHandles.SafePipeHandle pipe)
    { uint pid; if (!GetNamedPipeServerProcessId(pipe, out pid) || pid == 0) throw new InvalidDataException("Pipe server unavailable."); return pid; }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);
    private static T Export<T>(IntPtr module, string name) where T : Delegate
    { var address = GetProcAddress(module, name); if (address == IntPtr.Zero) throw new EntryPointNotFoundException(name); return Marshal.GetDelegateForFunctionPointer<T>(address); }
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode, SetLastError = true)] private delegate IntPtr Open(string name);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Close(IntPtr adapter);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void Luid(IntPtr adapter, out ulong luid);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private delegate bool Get(IntPtr adapter, IntPtr bytes, ref uint size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, SetLastError = true)] private delegate uint Version();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr LoadLibraryExW(string path, IntPtr file, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)] private static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll")] private static extern bool FreeLibrary(IntPtr module);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint ConvertInterfaceLuidToIndex(ref ulong luid, out uint index);
}
