using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Reflection;
using System.Security;
using System.Security.AccessControl;
using Kermaria.NativeVpn.WireGuard;
using Kermaria.NativeVpn;

NetworkTests.Run();

static void Check(bool value, string message) { if (!value) throw new Exception(message); }
static void Throws(Action action) { try { action(); } catch (ArgumentException) { return; } throw new Exception("Argument invalide accepté"); }
Check(Marshal.SizeOf<WireGuardInterfaceNative>() == 80, "interface size");
Check(Marshal.OffsetOf<WireGuardInterfaceNative>(nameof(WireGuardInterfaceNative.PeersCount)).ToInt32() == 72, "peers offset");
Check(Marshal.SizeOf<WireGuardPeerNative>() == 136, "peer size");
Check(Marshal.OffsetOf<WireGuardPeerNative>(nameof(WireGuardPeerNative.Endpoint)).ToInt32() == 76, "endpoint offset");
Check(Marshal.OffsetOf<WireGuardPeerNative>(nameof(WireGuardPeerNative.LastHandshake)).ToInt32() == 120, "handshake offset");
Check(Marshal.SizeOf<WireGuardAllowedIpNative>() == 24, "allowed ip size");
Check(Marshal.OffsetOf<WireGuardAllowedIpNative>(nameof(WireGuardAllowedIpNative.Flags)).ToInt32() == 20, "allowed ip flags");
// Read-only native handle and DACL check of the actual drive root; no DLL or driver load.
if (OperatingSystem.IsWindows())
{
    var verify = typeof(SecureWireGuardLibrary).GetMethod("OpenAndVerify", BindingFlags.NonPublic | BindingFlags.Static)!;
    using var rootHandle = (IDisposable)verify.Invoke(null, new object[] { Path.GetPathRoot(Environment.SystemDirectory)!, true })!;
    var validate = typeof(SecureWireGuardLibrary).GetMethod("ValidateDescriptor", BindingFlags.NonPublic | BindingFlags.Static)!;
    const string installer = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    void Acl(string owner, uint rights, bool directory, bool allowed)
    {
        var descriptor = new RawSecurityDescriptor($"O:{owner}D:(A;;0x{rights:X8};;;AU)");
        try
        {
            validate.Invoke(null, new object[] { descriptor, "test", directory });
            Check(allowed, "ACL dangereuse acceptée");
        }
        catch (TargetInvocationException ex) when (ex.InnerException is SecurityException)
        { Check(!allowed, "ACL sûre refusée"); }
    }
    Acl(installer, 4, true, true);
    Acl(installer, 0, false, false);
    foreach (uint right in new uint[] { 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x40000000 }) Acl(installer, right, true, false);
    Acl("SY", 2, false, false);
}
new WireGuardAllowedIp(IPAddress.Parse("10.0.0.0"), 8).Validate();
new WireGuardAllowedIp(IPAddress.Parse("172.16.0.0"), 12).Validate();
new WireGuardAllowedIp(IPAddress.Parse("192.168.0.0"), 16).Validate();
Throws(() => new WireGuardAllowedIp(IPAddress.Parse("0.0.0.0"), 0).Validate());
Throws(() => new WireGuardAllowedIp(IPAddress.Parse("172.16.0.0"), 11).Validate());
Throws(() => new WireGuardAllowedIp(IPAddress.Parse("8.8.8.0"), 24).Validate());
Throws(() => new WireGuardAllowedIp(IPAddress.Parse("10.0.0.1"), 24).Validate());
WireGuardConfiguration Config(string endpoint, byte prefix = 24, ushort keepalive = 25, byte[]? privateKey = null) => new()
{
    LibraryPath = Path.GetFullPath("wireguard.dll"), LibrarySha256 = Enumerable.Repeat((byte)1, 32).ToArray(),
    PrivateKey = privateKey ?? Enumerable.Repeat((byte)2, 32).ToArray(),
    PeerPublicKey = Enumerable.Repeat((byte)3, 32).ToArray(),
    Endpoint = new IPEndPoint(IPAddress.Parse(endpoint), 51820),
    LocalAddress = IPAddress.Parse("172.16.0.1"), LocalPrefixLength = prefix,
    AllowedIps = new[] { new WireGuardAllowedIp(IPAddress.Parse("10.0.0.0"), 8) },
    PersistentKeepaliveSeconds = keepalive, ConfigureNetwork = _ => new MemoryStream()
};
Config("192.0.2.1").Validate();
byte[] serialized;
using (var payload = new WireGuardConfigurationBuffer(Config("192.0.2.1")))
{
    serialized = payload.Bytes;
    Check(serialized.Length == 240 && serialized[6] == 2 && serialized[88] == 3, "keys or length");
    Check(serialized[156] == 2 && serialized[158] == 0xca && serialized[159] == 0x6c, "sockaddr endpoint");
    Check(serialized[216] == 10 && serialized[232] == 2 && serialized[234] == 8, "allowed IP");
}
Check(serialized.All(b => b == 0), "secret buffer not cleared");
using (var listener = new WireGuardConfigurationBuffer(Config("192.0.2.1"), 51820))
{
    Check(BinaryPrimitives.ReadUInt32LittleEndian(listener.Bytes) == 14, "listener interface flags");
    Check(BinaryPrimitives.ReadUInt16LittleEndian(listener.Bytes.AsSpan(4)) == 51820, "listener port must use native byte order");
    Check(listener.Bytes[6] == 2 && listener.Bytes[88] == 3 && listener.Bytes.Length == 240, "listener keys/ABI changed");
}
using (var client = new WireGuardConfigurationBuffer(Config("192.0.2.1")))
    Check(BinaryPrimitives.ReadUInt32LittleEndian(client.Bytes) == 10 && BinaryPrimitives.ReadUInt16LittleEndian(client.Bytes.AsSpan(4)) == 0, "client local port changed");
WireGuardManagedConfiguration Managed() => new()
{
    LibraryPath = Path.GetFullPath("wireguard.dll"), LibrarySha256 = Enumerable.Repeat((byte)1, 32).ToArray(),
    PrivateKey = Enumerable.Repeat((byte)2, 32).ToArray(), PeerPublicKey = Enumerable.Repeat((byte)3, 32).ToArray(),
    Endpoint = new IPEndPoint(IPAddress.Parse("192.0.2.1"), 51820), LocalAddress = IPAddress.Parse("172.16.0.1"),
    LocalPrefixLength = 32, AllowedIps = [new WireGuardAllowedIp(IPAddress.Parse("10.0.0.0"), 8)]
};
try { await WindowsWireGuardListeningEngine.StartWithManagedNetworkAsync(Managed(), 0, new DeniedAuthorization(), CancellationToken.None); throw new Exception("ephemeral listener accepted"); }
catch (ArgumentOutOfRangeException ex) when (ex.ParamName == "listenPort") { }
try { await WindowsWireGuardListeningEngine.StartWithManagedNetworkAsync(Managed(), 51820, new DeniedAuthorization(), CancellationToken.None); throw new Exception("listener authorization bypassed"); }
catch (UnauthorizedAccessException) { }
Throws(() => Config("127.0.0.1").Validate());
Throws(() => Config("192.0.2.1", prefix: 8).Validate());
Throws(() => Config("192.0.2.1", keepalive: 3601).Validate());
Throws(() => Config("192.0.2.1", privateKey: new byte[32]).Validate());
try
{
    await WindowsWireGuardEngine.StartAsync(Config("192.0.2.1"), new DeniedAuthorization(), CancellationToken.None);
    throw new Exception("Autorisation refusée mais démarrage accepté");
}
catch (UnauthorizedAccessException) { }
byte[] response = new byte[216];
byte[] key = Enumerable.Repeat((byte)7, 32).ToArray();
BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(72), 1);
BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(80), 1);
key.CopyTo(response, 88);
var now = DateTimeOffset.UtcNow;
BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(200), (ulong)now.AddSeconds(-5).ToFileTime());
BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(184), 42);
var result = WireGuardObservationParser.Parse(response, key, 4, "10.0.0.1", now, TimeSpan.FromMinutes(3));
Check(result.Negotiated && result.TxBytes == 42, "handshake or counter");
Check(result.Protocol == NativeProtocolIds.WireGuard && result.Protocol == "wireguard", "canonical service protocol ID");
// A fresh handshake is insufficient when the driver reports wider or missing grants.
byte[] grantedResponse = new byte[216 + 2 * 24];
response.CopyTo(grantedResponse, 0);
BinaryPrimitives.WriteUInt32LittleEndian(grantedResponse.AsSpan(208), 2);
void WritePrefix(int offset, string network, byte cidr)
{
    IPAddress.Parse(network).GetAddressBytes().CopyTo(grantedResponse, offset);
    BinaryPrimitives.WriteUInt16LittleEndian(grantedResponse.AsSpan(offset + 16), 2);
    grantedResponse[offset + 18] = cidr;
}
WritePrefix(216, "10.1.0.0", 16);
WritePrefix(240, "192.168.10.1", 32);
WireGuardAllowedIp[] grants = [new(IPAddress.Parse("192.168.10.1"), 32), new(IPAddress.Parse("10.1.0.0"), 16)];
NativeObservation FromDriver(byte[] bytes) => WireGuardObservationParser.ParseConfigured(
    bytes, key, 4, "10.0.0.1", now, TimeSpan.FromMinutes(3), grants);
void RejectScope(byte[] bytes)
{
    try { FromDriver(bytes); throw new Exception("Écart de préfixes WireGuard accepté"); }
    catch (InvalidDataException) { }
}
Check(FromDriver(grantedResponse).Negotiated, "driver may reorder the exact configured grants");
RejectScope(response);
WritePrefix(216, "10.0.0.0", 8);
RejectScope(grantedResponse);
WritePrefix(216, "192.168.10.1", 32);
RejectScope(grantedResponse);
WritePrefix(216, "10.1.0.0", 16);
grantedResponse[232] = 23; // AF_INET6
RejectScope(grantedResponse);
grantedResponse[232] = 2;
grantedResponse[236] = 1; // WIREGUARD_ALLOWED_IP_REMOVE
RejectScope(grantedResponse);
grantedResponse[236] = 0;
grantedResponse[88] ^= 1;
RejectScope(grantedResponse);
Check(!WireGuardObservationParser.Parse(response, new byte[32], 4, null, now, TimeSpan.FromMinutes(3)).Negotiated, "wrong peer");
BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(200), (ulong)now.AddDays(-1).ToFileTime());
Check(!WireGuardObservationParser.Parse(response, key, 4, null, now, TimeSpan.FromMinutes(3)).Negotiated, "stale handshake");
BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(200), (ulong)now.AddSeconds(1).ToFileTime());
Check(!WireGuardObservationParser.Parse(response, key, 4, null, now, TimeSpan.FromMinutes(3)).Negotiated, "future handshake");
BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(200), 0);
Check(!WireGuardObservationParser.Parse(response, key, 4, null, now, TimeSpan.FromMinutes(3)).Negotiated, "missing handshake");
try { WireGuardObservationParser.Parse(response.AsSpan(0, 100), key, 4, null, now, TimeSpan.FromMinutes(3)); throw new Exception("truncated accepted"); }
catch (InvalidDataException) { }
BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(72), 2);
try { WireGuardObservationParser.Parse(response, key, 4, null, now, TimeSpan.FromMinutes(3)); throw new Exception("extra peer accepted"); }
catch (InvalidDataException) { }
BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(72), 1);
BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(208), uint.MaxValue);
try { WireGuardObservationParser.Parse(response, key, 4, null, now, TimeSpan.FromMinutes(3)); throw new Exception("bad length accepted"); }
catch (InvalidDataException) { }
Console.WriteLine("Tests ABI, préfixes et observation réussis.");

sealed class DeniedAuthorization : INativeAuthorization
{
    public void Check() => throw new UnauthorizedAccessException();
}
