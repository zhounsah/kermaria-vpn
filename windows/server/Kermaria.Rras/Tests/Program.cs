using System.Collections;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Rras;
using Kermaria.Rras;

if (args is ["--check-sstp-correlation-receipt"])
{
    var check = SstpOperatorOutput.CheckReceipt(Console.In);
    Console.WriteLine(SstpOperatorOutput.FormatReceiptCheck(check));
    Environment.ExitCode = check.Status == SstpReceiptStatus.ConsistentProjection ? 0 : 1;
    return;
}

if (args is ["--sstp-correlation-receipt-fixtures"])
{
    SstpProjectionTests.RunCorrelationReceipt();
    return;
}

if (args is ["--read-native-sstp"] or ["--read-native-sstp-details"])
{
    var sstpObservation = new WindowsRrasSstpProjectionReader().Read();
    Console.WriteLine(SstpOperatorOutput.Format(sstpObservation, args[0] == "--read-native-sstp-details"));
    return;
}

// Native status decoding uses only documented SERVICE_STATUS_PROCESS fields.
Check(RrasInventoryValidation.FromNative(0x20, 4, 42, 0).Service == ServiceObservation.Running, "valid service state");
Check(RrasInventoryValidation.FromNative(0x10, 1, 0, 0).Service == ServiceObservation.Stopped, "stopped service");
foreach (uint state in new uint[] { 2, 3, 5, 6, 7 })
    Check(RrasInventoryValidation.FromNative(0x20, state, 0, 0).Service == ServiceObservation.Transitional, "transitional state");
foreach (var entry in new (uint type, uint state, uint pid, uint flags)[] {
    (0x20, 0, 42, 0), (0x20, 8, 42, 0), (0, 4, 42, 0), (1, 4, 42, 0),
    (0x30, 4, 42, 0), (0x20, 4, 0, 0), (0x20, 4, 42, 2) })
    Check(RrasInventoryValidation.FromNative(entry.type, entry.state, entry.pid, entry.flags).Service == ServiceObservation.Unavailable, "invalid native status accepted");
Check(RrasInventoryValidation.Validate(new(ServiceObservation.Absent, 5)).Service == ServiceObservation.Unavailable, "access denied is not absence");
Check(RrasInventoryValidation.Validate(new(ServiceObservation.Absent, 1060)).Service == ServiceObservation.Absent, "service absence code");
Check(RrasInventoryValidation.Validate(new(ServiceObservation.Running, 5)).Service == ServiceObservation.Unavailable, "error cannot establish running");
Check(RrasInventoryValidation.Validate(new((ServiceObservation)99, null)).Service == ServiceObservation.Unavailable, "unknown state");
var invalidInventory = new RrasAdapter(RrasProtocol.Sstp, new InventoryDouble(new(ServiceObservation.Running, 5)));
var now = DateTimeOffset.UtcNow;
var observed = new RrasObservation(RrasProtocol.Sstp, "s1", "principal", SessionState.Active, now);
var binding = new RrasBinding(RrasProtocol.Sstp, "s1", "principal", "org", "policy", "10.0.0.0/8", "acl");
var policy = new PolicyEvidence("org", "policy", 1, now.AddMinutes(-1), now.AddMinutes(1), "principal", "10.0.0.0/8", "acl", true, true, true, true, true);
Check(invalidInventory.Inventory().Service == ServiceObservation.Unavailable &&
      invalidInventory.Evaluate(observed, binding, policy, now, TimeSpan.FromSeconds(30)).Reason == DecisionReason.Unavailable,
      "unverified inventory cannot yield a candidate");
var failure = new RrasAdapter(RrasProtocol.Ikev2, new ThrowingInventory());
Check(failure.Inventory().Service == ServiceObservation.Unavailable, "inventory exceptions fail closed");

var good = new ReportedRrasSession("principal", "domain", ObservedTunnel.Unknown, 0x10);
var invalid = good with { Tunnel = (ObservedTunnel)1 };
var changing = new ChangingList(good, invalid);
var source = new RrasSessionSource(new Reader(new(SessionReadStatus.Available, changing, null)));
var snapshot = source.Read();
Check(snapshot.Status == SessionReadStatus.Available && snapshot.Sessions.Count == 1 && snapshot.Sessions[0] == good && changing.Enumerations == 1,
    "validated sessions must be captured once");
Check(source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Ikev2) is null &&
      source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Sstp) is null,
    "ambiguous protocol and unverified certificate must fail closed");
changing.First = invalid;
Check(snapshot.Sessions[0] == good, "published snapshot must not change with source");
foreach (var input in new IReadOnlyList<ReportedRrasSession>[] {
    new ChangingList(invalid, good), new CountMismatch(good, 0), new CountMismatch(good, 2),
    new CountMismatch(good, 4097), new CountMismatch(good, -1) })
{
    var result = new RrasSessionSource(new Reader(new(SessionReadStatus.Available, input, null))).Read();
    Check(result.Status == SessionReadStatus.Unavailable && result.Sessions.Count == 0, "bad or inconsistent source must fail closed");
}
var failed = new RrasSessionSource(new Reader(new(SessionReadStatus.Unavailable, new[] { good }, 5))).Read();
Check(failed.Status == SessionReadStatus.Unavailable && failed.ErrorCode == 5 && failed.Sessions.Count == 0, "discard partial errors");
var thrown = new RrasSessionSource(new ThrowingReader()).Read();
Check(thrown.Status == SessionReadStatus.Unavailable && thrown.Sessions.Count == 0, "reader exception fails closed");
// Fabricated RAS_CONNECTION_0 buffers for both Windows ABIs; this does not
// exercise MprAdminConnectionEnum or establish a real RRAS session.
foreach (int pointerSize in new[] { 4, 8 })
{
    int rawSize = 2 * pointerSize + 12 + 2 * (257 + 257 + 16 + 17);
    int size = (rawSize + pointerSize - 1) / pointerSize * pointerSize;
    var bytes = new byte[size];
    BinaryPrimitives.WriteUInt32LittleEndian(bytes, 42);
    int userOffset = 2 * pointerSize + 12 + 257 * 2;
    bytes[userOffset] = (byte)'a';
    var handles = new HashSet<ulong>();
    var sessions = new List<ReportedRrasSession>();
    Check(Connection0Decoder.TryAdd(bytes, pointerSize, handles, sessions), "valid ABI fixture");
    Check(!Connection0Decoder.TryAdd(bytes, pointerSize, handles, sessions) && sessions.Count == 1, "duplicate handle rejected");
    Check(!Connection0Decoder.TryDecode(bytes.AsSpan(0, size - 1), pointerSize, out _, out _), "truncated ABI rejected");
    var missingHandle = (byte[])bytes.Clone();
    Array.Clear(missingHandle, 0, pointerSize);
    Check(!Connection0Decoder.TryDecode(missingHandle, pointerSize, out _, out _), "zero handle rejected");
    var malformed = (byte[])bytes.Clone();
    malformed[userOffset] = 0x00;
    malformed[userOffset + 1] = 0xD8;
    Check(!Connection0Decoder.TryDecode(malformed, pointerSize, out _, out _), "malformed UTF-16 rejected");
    var unterminated = (byte[])bytes.Clone();
    for (int i = 0; i < 257; i++) unterminated[userOffset + i * 2] = (byte)'x';
    Check(!Connection0Decoder.TryDecode(unterminated, pointerSize, out _, out _), "unterminated field rejected");
}
// Generated SDK metadata layout: assert the running architecture, not a live RRAS result.
int portSize = Marshal.SizeOf<RAS_PORT_0>();
Check(portSize == (IntPtr.Size == 8 ? 392 : 380), "RAS_PORT_0 ABI size");
Check(Marshal.OffsetOf<RAS_PORT_0>(nameof(RAS_PORT_0.wszDeviceType)).ToInt32() == 2 * IntPtr.Size + 12 + 2 * (17 + 17 + 129), "RAS_PORT_0 device type offset");
Check(PortDecoder.ValidPage(0, 0, 0, 0, false), "empty ports accepted");
Check(!PortDecoder.ValidPage(5, 0, 0, 0, false) && !PortDecoder.ValidPage(234, 1, 1, 0, true), "native errors rejected");
Check(!PortDecoder.ValidPage(0, 1, 1, 0, false) && !PortDecoder.ValidPage(0, 1, 2, 0, true) &&
      !PortDecoder.ValidPage(0, 4097, 4097, 0, true) && !PortDecoder.ValidPage(0, 1, 1, 1, true), "partial ports rejected");
var ports = new List<ReportedRrasPort>();
var portHandles = new HashSet<nint>();
var port = new RAS_PORT_0 { hPort = new HANDLE((nint)123), dwPortCondition = (RAS_PORT_CONDITION)999 };
"SSTP".AsSpan().CopyTo(port.wszDeviceType.AsSpan());
Check(PortDecoder.TryAdd(port, portHandles, ports) && ports[0].DeviceType == "SSTP" &&
      ports[0].RawCondition == 999 && ports[0].Tunnel == ObservedTunnel.Unknown, "raw device type cannot classify protocol");
Check(!PortDecoder.TryAdd(port, portHandles, ports) && ports.Count == 1, "duplicate ports rejected");
var badPort = new RAS_PORT_0 { hPort = new HANDLE((nint)124) };
badPort.wszDeviceType.AsSpan().Fill('x');
Check(!PortDecoder.TryAdd(badPort, portHandles, ports), "unterminated port type rejected");
badPort.wszDeviceType.AsSpan().Clear();
badPort.wszDeviceType.AsSpan()[0] = '\ud800';
Check(!PortDecoder.TryAdd(badPort, portHandles, ports), "malformed port UTF-16 rejected");
badPort.hPort = new HANDLE((nint)0);
Check(!PortDecoder.TryAdd(badPort, portHandles, ports), "null port handle rejected");
// Generated RAS_CONNECTION_EX fixtures, not live RRAS data.
if (IntPtr.Size == 8)
    Check(Marshal.SizeOf<RAS_CONNECTION_EX>() == 1672 &&
          Marshal.OffsetOf<RAS_CONNECTION_EX>(nameof(RAS_CONNECTION_EX.ProjectionInfo)).ToInt32() == 1456 &&
          Marshal.OffsetOf<RAS_CONNECTION_EX>(nameof(RAS_CONNECTION_EX.hConnection)).ToInt32() == 1656, "generated x64 layout changed");
Check(ProjectionDecoder.ValidPage(0, 0, 0, false) && !ProjectionDecoder.ValidPage(5, 0, 0, false) &&
      !ProjectionDecoder.ValidPage(234, 1, 2, true) && !ProjectionDecoder.ValidPage(0, 1, 1, false) &&
      !ProjectionDecoder.ValidPage(0, 1, 2, true) && !ProjectionDecoder.ValidPage(0, 4097, 4097, true), "invalid EnumEx page");
var projections = new List<ReportedRrasProjection>();
var connectionHandles = new HashSet<nint>();
var connectionGuids = new HashSet<Guid>();
var ex = new RAS_CONNECTION_EX { Header = ProjectionDecoder.Header(), hConnection = new HANDLE((nint)42), guid = Guid.NewGuid(), dwConnectionFlags = (RAS_FLAGS)0x10 };
ex.ProjectionInfo.projectionInfoType = 2;
Check(ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections) && projections[0].Protocol == RrasProjectionProtocol.Ikev2, "IKEv2 projection not recognized");
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "duplicate connection accepted");
var duplicateGuid = ex; duplicateGuid.hConnection = new HANDLE((nint)43);
Check(!ProjectionDecoder.TryAdd(duplicateGuid, connectionHandles, connectionGuids, projections), "duplicate GUID accepted");
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)44); ex.ProjectionInfo.projectionInfoType = 1;
Check(ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Unknown, "PPP is not SSTP");
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)45); ex.ProjectionInfo.projectionInfoType = 2; ex.dwConnectionFlags = (RAS_FLAGS)0x11;
Check(ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Unknown, "contradictory flags");
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)46); ex.dwConnectionFlags = (RAS_FLAGS)0x10; ex.ProjectionInfo.projectionInfoType = 255;
Check(ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Unknown, "unknown projection");
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)48); ex.ProjectionInfo.projectionInfoType = 2; ex.dwConnectionFlags = 0;
Check(ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Unknown, "missing IKE flag");
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)0);
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "missing handle");
// Unknown flag bits must not be interpreted as compatible with IKEv2. The
// raw value is still diagnostic; no value in this matrix can assert SSTP.
for (int bit = 0; bit < 32; bit++)
{
    uint unknownBit = 1u << bit;
    if ((unknownBit & 0x3bu) != 0) continue;
    var uncertain = new RAS_CONNECTION_EX { Header = ProjectionDecoder.Header(), hConnection = new HANDLE((nint)(200 + bit)), guid = Guid.NewGuid(), dwConnectionFlags = (RAS_FLAGS)(0x10u | unknownBit) };
    uncertain.ProjectionInfo.projectionInfoType = 2;
    Check(ProjectionDecoder.TryAdd(uncertain, connectionHandles, connectionGuids, projections) &&
          projections[^1].Protocol == RrasProjectionProtocol.Unknown && projections[^1].RawFlags == (0x10u | unknownBit), "unknown flag must remain advisory");
}
foreach (uint flags in new uint[] { 0x10, 0x12, 0x18, 0x30, 0x3a })
{
    var supported = new RAS_CONNECTION_EX { Header = ProjectionDecoder.Header(), hConnection = new HANDLE((nint)(300 + flags)), guid = Guid.NewGuid(), dwConnectionFlags = (RAS_FLAGS)flags };
    supported.ProjectionInfo.projectionInfoType = 2;
    Check(ProjectionDecoder.TryAdd(supported, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Ikev2, "documented IKE flags");
    supported.hConnection = new HANDLE((nint)(400 + flags)); supported.guid = Guid.NewGuid(); supported.ProjectionInfo.projectionInfoType = 1;
    Check(ProjectionDecoder.TryAdd(supported, connectionHandles, connectionGuids, projections) && projections[^1].Protocol == RrasProjectionProtocol.Unknown, "PPP never proves SSTP");
}
ex.guid = Guid.NewGuid(); ex.hConnection = new HANDLE((nint)47); ex.Header.size--;
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "invalid header");
ex.Header = ProjectionDecoder.Header(); ex.Header.type = 99;
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "invalid header type");
ex.Header = ProjectionDecoder.Header(); ex.wszUserName.AsSpan().Fill('x');
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "unterminated user");
ex.wszUserName.AsSpan().Clear(); ex.wszUserName.AsSpan()[0] = '\ud800';
Check(!ProjectionDecoder.TryAdd(ex, connectionHandles, connectionGuids, projections), "invalid UTF-16");
Console.WriteLine("RRAS snapshot: changing source, inconsistent counts and protocol ambiguity passed with doubles.");
CorrelationTests.Run();
CorrelationReadTests.Run();
SstpProjectionTests.Run();

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
sealed class Reader(SessionSnapshot snapshot) : IRrasSessionReader { public SessionSnapshot Read() => snapshot; }
sealed class ThrowingReader : IRrasSessionReader { public SessionSnapshot Read() => throw new InvalidOperationException(); }
sealed class InventoryDouble(RrasInventory result) : IRrasInventory { public RrasInventory Read() => result; }
sealed class ThrowingInventory : IRrasInventory { public RrasInventory Read() => throw new InvalidOperationException(); }
sealed class ChangingList(ReportedRrasSession first, ReportedRrasSession later) : IReadOnlyList<ReportedRrasSession>
{
    public ReportedRrasSession First = first;
    public int Enumerations;
    public int Count => 1;
    public ReportedRrasSession this[int index] => index == 0 ? First : throw new ArgumentOutOfRangeException(nameof(index));
    public IEnumerator<ReportedRrasSession> GetEnumerator() { yield return ++Enumerations == 1 ? First : later; }
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
sealed class CountMismatch(ReportedRrasSession item, int count) : IReadOnlyList<ReportedRrasSession>
{
    public int Count => count;
    public ReportedRrasSession this[int index] => index == 0 ? item : throw new ArgumentOutOfRangeException(nameof(index));
    public IEnumerator<ReportedRrasSession> GetEnumerator() { yield return item; }
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
