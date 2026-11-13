using Kermaria.Rras;
using System.Buffers.Binary;
using System.Text;
using System.Reflection;
using System.Runtime.InteropServices;

var now = DateTimeOffset.Parse("2026-11-06T12:00:00Z");
var inventory = new FakeInventory { Status = ServiceObservation.Running };
int checks = 0;
foreach (var protocol in new[] { RrasProtocol.Ikev2, RrasProtocol.Sstp })
{
    var adapter = new RrasAdapter(protocol, inventory);
    var observation = new RrasObservation(protocol, "session-1", "principal-1", SessionState.Active, now);
    var binding = new RrasBinding(protocol, "session-1", "principal-1", "org-1", "policy-1", "10.2.0.0/16", "acl-1");
    var policy = new PolicyEvidence("org-1", "policy-1", 7, now.AddMinutes(-1), now.AddMinutes(1), "principal-1", "10.2.0.0/16", "acl-1", true, true, true, true, true);
    Evaluation Eval(RrasObservation o, RrasBinding b, PolicyEvidence p, DateTimeOffset time) => adapter.Evaluate(o, b, p, time, TimeSpan.FromSeconds(30));
    void Check(DecisionReason expected, RrasObservation o, RrasBinding b, PolicyEvidence p, DateTimeOffset time)
    {
        var result = Eval(o, b, p, time);
        if (result.Reason != expected || (expected == DecisionReason.Candidate ? result.PolicyRevision != 7 : result.PolicyRevision != null))
            throw new Exception($"{protocol}: expected {expected}, got {result}");
        checks++;
    }
    Check(DecisionReason.Candidate, observation, binding, policy, now);
    if (adapter.Evaluate(null, binding, policy, now, TimeSpan.FromSeconds(30)).Reason != DecisionReason.InvalidInput ||
        adapter.Evaluate(observation, binding, null, now, TimeSpan.FromSeconds(30)).Reason != DecisionReason.InvalidInput)
        throw new Exception("Missing evidence must be refused");
    checks += 2;
    Check(DecisionReason.ScopeMismatch, observation with { Principal = "other" }, binding, policy, now);
    Check(DecisionReason.ScopeMismatch, observation with { SessionId = "other" }, binding, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { Organization = "other" }, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { PolicyId = "other" }, policy, now);
    Check(DecisionReason.ScopeMismatch, observation, binding with { Protocol = protocol == RrasProtocol.Sstp ? RrasProtocol.Ikev2 : RrasProtocol.Sstp }, policy, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { SignatureVerified = false }, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { IsCurrent = false }, now);
    Check(DecisionReason.PolicyInvalid, observation, binding, policy with { Revision = 0 }, now);
    Check(DecisionReason.PolicyInvalid, observation with { ObservedAt = now.AddMinutes(1) }, binding, policy, now.AddMinutes(1));
    Check(DecisionReason.Revoked, observation, binding, policy with { RevocationKnownGood = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { RouteGranted = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { Route = "10.3.0.0/16" }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { AclGranted = false }, now);
    Check(DecisionReason.RouteOrAclDenied, observation, binding, policy with { AclId = "other" }, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "0.0.0.0/0" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "10.2.1.1/16" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Route = "172.0.0.0/8" }, policy, now);
    Check(DecisionReason.InvalidInput, observation, binding with { Principal = "" }, policy, now);
    Check(DecisionReason.Stale, observation with { ObservedAt = now.AddSeconds(1) }, binding, policy, now);
    Check(DecisionReason.Stale, observation with { ObservedAt = now.AddSeconds(-31) }, binding, policy, now);
    Check(DecisionReason.Unavailable, observation with { State = SessionState.Unknown }, binding, policy, now);
    inventory.Status = ServiceObservation.Unavailable;
    Check(DecisionReason.Unavailable, observation, binding, policy, now);
    inventory.Status = ServiceObservation.Running;
    if (adapter.Provision() != ProvisioningResult.Unavailable || adapter.Provision() != ProvisioningResult.Unavailable) throw new Exception("Provisioning must remain closed");
    checks++;
}
Console.WriteLine($"RRAS doubles: {checks} checks passed; no native session or provisioning tested.");
var fakeSession = new ReportedRrasSession("utilisateur-test", "domaine-test", ObservedTunnel.Unknown, 0x10);
var sessionReader = new FakeSessions { Result = new(SessionReadStatus.Available, new[] { fakeSession }, null) };
var source = new RrasSessionSource(sessionReader);
var snapshot = source.Read();
if (snapshot.Status != SessionReadStatus.Available || snapshot.Sessions.Count != 1 ||
    source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Ikev2) is not null ||
    source.TryCreateObservation(snapshot.Sessions[0], RrasProtocol.Sstp) is not null ||
    source.TryCreateObservation(null, (RrasProtocol)42) is not null)
    throw new Exception("Ambiguous flags or missing identity must never create an observation");
sessionReader.Result = new(SessionReadStatus.Unavailable, new[] { fakeSession }, 5);
snapshot = source.Read();
if (snapshot.Status != SessionReadStatus.Unavailable || snapshot.Sessions.Count != 0 || snapshot.ErrorCode != 5)
    throw new Exception("Partial/error results must be discarded");
sessionReader.Result = new(SessionReadStatus.Available, new[] { fakeSession with { Tunnel = (ObservedTunnel)2 } }, null);
if (source.Read().Status != SessionReadStatus.Unavailable) throw new Exception("Unknown tunnel enum must fail closed");
sessionReader.Throw = true;
if (source.Read().Status != SessionReadStatus.Unavailable) throw new Exception("Reader failure must fail closed");
Console.WriteLine("RRAS session doubles: 4 grouped checks passed; ambiguous protocol and certificate refused.");
foreach (int pointerSize in new[] { 4, 8 })
{
    int start = pointerSize * 2 + 12;
    int rawSize = start + 2 * (257 + 257 + 16 + 17);
    int size = (rawSize + pointerSize - 1) / pointerSize * pointerSize;
    if (pointerSize == IntPtr.Size)
    {
        var native = typeof(WindowsRrasSessionReader).GetNestedType("Native", BindingFlags.NonPublic)!;
        var layout = native.GetNestedType("Connection0", BindingFlags.NonPublic)!;
        if (Marshal.SizeOf(layout) != size || Marshal.OffsetOf(layout, "UserName").ToInt32() != start + 257 * 2 ||
            Marshal.OffsetOf(layout, "LogonDomain").ToInt32() != start + 514 * 2)
            throw new Exception("Level-0 managed layout disagrees with decoder");
    }
    byte[] frame = new byte[size];
    frame[0] = 1; // synthetic nonzero handle, never dereferenced
    BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(pointerSize * 2 + 8), 0x10);
    Encoding.Unicode.GetBytes("utilisateur-test").CopyTo(frame, start + 257 * 2);
    Encoding.Unicode.GetBytes("domaine-test").CopyTo(frame, start + 514 * 2);
    if (!Connection0Decoder.TryDecode(frame, pointerSize, out var decoded) || decoded != fakeSession)
        throw new Exception("Valid level-0 fixture was not decoded as unknown");
    if (Connection0Decoder.TryDecode(frame.AsSpan(0, size - 1), pointerSize, out _)) throw new Exception("Truncated structure accepted");
    frame[0] = 0;
    if (Connection0Decoder.TryDecode(frame, pointerSize, out _)) throw new Exception("Null handle accepted");
    frame[0] = 1;
    Array.Fill(frame, (byte)0x41, start, 257 * 2);
    if (Connection0Decoder.TryDecode(frame, pointerSize, out _)) throw new Exception("Unterminated interface accepted");
    Array.Clear(frame, start, 257 * 2);
    Array.Fill(frame, (byte)0x41, start + 257 * 2, 257 * 2);
    if (Connection0Decoder.TryDecode(frame, pointerSize, out _)) throw new Exception("Unterminated user accepted");
    Array.Clear(frame, start + 257 * 2, 257 * 2);
    frame[start + 257 * 2] = 10;
    if (Connection0Decoder.TryDecode(frame, pointerSize, out _)) throw new Exception("Control character accepted");
    frame[start + 257 * 2] = 0;
    frame[start + 257 * 2 + 1] = 0xD8;
    if (Connection0Decoder.TryDecode(frame, pointerSize, out _)) throw new Exception("Unpaired UTF-16 surrogate accepted");
}
sessionReader.Throw = false;
sessionReader.Result = new(SessionReadStatus.Available, Enumerable.Repeat(fakeSession, 4097).ToArray(), null);
if (source.Read().Status != SessionReadStatus.Unavailable) throw new Exception("Excessive session count accepted");
sessionReader.Result = new(SessionReadStatus.Available, new[] { fakeSession with { UserName = new string('a', 257) } }, null);
if (source.Read().Status != SessionReadStatus.Unavailable) throw new Exception("Excessive principal accepted");
sessionReader.Result = new(SessionReadStatus.Available, new[] { fakeSession }, 5);
if (source.Read().Status != SessionReadStatus.Unavailable) throw new Exception("Success with error code accepted");
Console.WriteLine("RRAS native structure fixtures: x86/x64 and malformed snapshots passed; no live RRAS read.");
if (args.Contains("--local-scm"))
{
    var actual = new WindowsRrasInventory().Read();
    Console.WriteLine($"Local SCM observation: {actual.Service}; error: {actual.ErrorCode?.ToString() ?? "none"}.");
}

sealed class FakeInventory : IRrasInventory
{
    public ServiceObservation Status { get; set; }
    public RrasInventory Read() => new(Status, null);
}

sealed class FakeSessions : IRrasSessionReader
{
    public required SessionSnapshot Result { get; set; }
    public bool Throw { get; set; }
    public SessionSnapshot Read() => Throw ? throw new InvalidOperationException() : Result;
}
