// Executed by a separate Kermaria.Agent.Tests assembly; excluded from the service.
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Runtime.InteropServices;
using Kermaria.Agent;
using Kermaria.NetworkAccess;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.Ras;

if (args.FirstOrDefault() is "--openvpn-provisioning" or "--openvpn-provisioning-fixtures" or "--openvpn-incomplete-fixtures")
{
    Environment.ExitCode = OpenVpnProvisioningPreflight.Run(args);
    return;
}

int count = 0;
void Check(bool value) { if (!value) throw new Exception("Assertion client natif géré"); count++; }
void Reject(Action action)
{
    try { action(); } catch (Exception ex) when (ex is AuthenticationException or InvalidDataException or CryptographicException or UnauthorizedAccessException or FormatException or System.Text.Json.JsonException) { count++; return; }
    throw new Exception("Cas négatif accepté");
}
var now = DateTimeOffset.UtcNow;
string sid = "S-1-5-21-1-2-3-1001", cert = new('B', 64);
Guid machine = Guid.NewGuid();
var p = new L3ActiveProfile("profile", "Test", "020000000001", "020000000002", "10.9.0.2", "10.9.0.1", 1, 10, 1,
    "Kermaria", "192.168.100.10", "192.168.100.225", 4433, "vpn.example.test", "org", "hub", new('A', 64), cert,
    DeploymentScope: ManagedNativeContract.Mode, WindowsAuthenticationEndpoint: "https://vpn.example.test:5090/api/v1/client/windows-network-grant?clientId=client", DnsServers: ["10.20.0.53"]);
Check(ManagedNativeTemplates.From([p]).Length == 3);
Check(ManagedNativeTemplates.From([p with { DeploymentScope = "LAB_ONLY" }]).Length == 0);
Check(ManagedNativeTemplates.From([p with { WindowsAuthenticationEndpoint = null }]).Length == 0);
Check(ManagedNativeTemplates.From([p]).Select(x => x.Id).Distinct().Count() == 3);
Check(ManagedNativeTrust.KerberosOrigin(p, "client").Port == 5090);
Reject(() => ManagedNativeTrust.KerberosOrigin(p with { WindowsAuthenticationEndpoint = p.WindowsAuthenticationEndpoint!.Replace(p.ServerName, "other.example.test") }, "client"));
Reject(() => ManagedNativeTrust.KerberosOrigin(p, "other"));
using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var settings = new ManagedNativeSettings("client", Convert.ToBase64String(signing.ExportSubjectPublicKeyInfo()));
foreach (string protocol in new[] { "ikev2", "l2tp_ipsec", "wireguard" })
{
    var template = ManagedNativeTemplates.From([p]).Single(t => t.Protocol == protocol);
    Check(template.Id == ManagedNativeContract.ProfileId(p.Id, protocol));
    var request = new ManagedNativeStageRequest("client", template.Id, protocol, machine, ["10.20.0.53"], Guid.NewGuid());
    var user = new ManagedNativeUserAuthorization(ManagedNativeContract.UserAuthorizationSchema, ManagedNativeContract.Mode, "org", "client", template.Id,
        machine, sid, cert, "hub", protocol, ManagedNativeContract.RequestDigest(request), null, 5, 10, now.AddSeconds(-5), now.AddSeconds(60));
    ManagedNativeTrust.User(user, request, template, settings, machine, sid); count++;
    Reject(() => ManagedNativeTrust.User(user, request with { RequestId = Guid.NewGuid() }, template, settings, machine, sid));
    Reject(() => ManagedNativeTrust.User(user with { SubjectSid = "S-1-5-21-1-2-3-1002" }, request, template, settings, machine, sid));
    Reject(() => ManagedNativeTrust.User(user with { MachineId = Guid.NewGuid() }, request, template, settings, machine, sid));
    Reject(() => ManagedNativeTrust.User(user with { ClientCertificateSha256 = new('C',64) }, request, template, settings, machine, sid));
    Reject(() => ManagedNativeTrust.User(user with { Hub = "foreign" }, request, template, settings, machine, sid));
    byte[] secret = protocol == "wireguard" ? RandomNumberGenerator.GetBytes(32) : protocol == "ikev2" ? [] : Encoding.UTF8.GetBytes("RandomTechnicalSecretLocalOnly987654321");
    var stage = new ManagedNativeStage(ManagedNativeContract.StageSchema, ManagedNativeContract.Mode, Guid.NewGuid(), "org", "client", template.Id, machine, sid, cert,
        "hub", protocol, 5, 11, "https://vpn.example.test:5093/", p.ServerName, p.TransportRemoteIp, protocol == "wireguard" ? (ushort)51820 : (ushort)500,
        "10.99.0.1", "10.99.0.0/24", protocol == "wireguard" ? "10.99.0.2" : null, new('D',40), ["10.20.0.0/24"], ["10.20.0.53"],
        protocol == "l2tp_ipsec" ? "kvpn123" : null, protocol == "l2tp_ipsec" ? "SRV25" : null,
        protocol == "wireguard" ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) : null,
        Convert.ToHexString(SHA256.HashData(secret)), now.AddSeconds(-5), now.AddSeconds(115));
    var origin = new Uri(stage.Origin);
    ManagedNativeTrust.Stage(stage, secret, template, settings, machine, sid, user, origin); count++;
    var envelope = ManagedNativeContract.Sign(stage, signing);
    Check(!Encoding.UTF8.GetString(Convert.FromBase64String(envelope.Payload)).Contains("sstpEap", StringComparison.Ordinal));
    Reject(() => ManagedNativeContract.Validate(stage with { SstpEap = new ManagedNativeSstpEap(13, "user@example.test", new('E',64)) }, now));
    Check(ManagedNativeContract.Verify<ManagedNativeStage>(envelope, settings.PublicKey) == stage || ManagedNativeContract.Verify<ManagedNativeStage>(envelope, settings.PublicKey).LeaseId == stage.LeaseId);
    Reject(() => ManagedNativeContract.Verify<ManagedNativeStage>(envelope with { Signature = Convert.ToBase64String(new byte[64]) }, settings.PublicKey));
    Reject(() => ManagedNativeTrust.Stage(stage with { SecretSha256 = new('0',64) }, secret, template, settings, machine, sid, user, origin));
    Reject(() => ManagedNativeTrust.Stage(stage with { Mode = "LAB_ONLY" }, secret, template, settings, machine, sid, user, origin));
    Reject(() => ManagedNativeTrust.Stage(stage with { ExpiresAt = now.AddSeconds(116) }, secret, template, settings, machine, sid, user, origin));
    Reject(() => ManagedNativeTrust.Stage(stage with { DnsServers = [] }, secret, template, settings, machine, sid, user, origin));
    Reject(() => ManagedNativeTrust.Stage(stage with { AllowedPrefixes = ["0.0.0.0/0"] }, secret, template, settings, machine, sid, user, origin));
    Reject(() => ManagedNativeTrust.Stage(stage with { Origin = "https://other.example.test:5093/" }, secret, template, settings, machine, sid, user, origin));
    var lease = new ManagedNativeLease(ManagedNativeContract.LeaseSchema, ManagedNativeContract.Mode, stage.LeaseId, "org", "client", template.Id, machine, sid, cert,
        "hub", protocol, ManagedNativeContract.Digest(envelope), "10.99.0.2", stage.PeerIp, 5, 12, stage.AllowedPrefixes, stage.DnsServers, now.AddSeconds(-5), now.AddSeconds(115));
    ManagedNativeTrust.Lease(lease, stage, envelope, "10.99.0.2"); count++;
    Reject(() => ManagedNativeTrust.Lease(lease with { AllowedPrefixes = ["10.20.0.0/16"] }, stage, envelope, "10.99.0.2"));
    Reject(() => ManagedNativeTrust.Lease(lease with { StageSha256 = new('A',64) }, stage, envelope, "10.99.0.2"));
    Reject(() => ManagedNativeTrust.Lease(lease with { ClientIp = "10.99.0.3" }, stage, envelope, "10.99.0.2"));
    Reject(() => ManagedNativeTrust.Lease(lease with { Sequence = 0 }, stage, envelope, "10.99.0.2"));
    CryptographicOperations.ZeroMemory(secret); Check(secret.All(b => b == 0));
}
// SSTP candidate: signed expectations only; no template, provider, PBK, dial or host activation.
{
    Check(!ManagedNativeContract.Protocol("sstp") && !ManagedNativeTemplates.From([p]).Any(t => t.Protocol == "sstp"));
    var template = new ManagedNativeTemplate("sstp-fixture", "sstp", p);
    var request = new ManagedNativeStageRequest("client", template.Id, "sstp", machine, ["10.20.0.53"], Guid.NewGuid());
    var user = new ManagedNativeUserAuthorization(ManagedNativeContract.UserAuthorizationSchema, ManagedNativeContract.Mode,
        "org", "client", template.Id, machine, sid, cert, "hub", "sstp", ManagedNativeContract.RequestDigest(request),
        null, 5, 10, now.AddSeconds(-5), now.AddSeconds(55));
    byte[] secret = [];
    var stage = new ManagedNativeStage(ManagedNativeContract.StageSchema, ManagedNativeContract.Mode, request.RequestId,
        "org", "client", template.Id, machine, sid, cert, "hub", "sstp", 5, 10,
        "https://vpn.example.test:5093/", p.ServerName, p.TransportRemoteIp, 443, "10.99.0.1", "10.99.0.0/24", null,
        new('D',40), ["10.20.0.0/24"], ["10.20.0.53"], null, null, null,
        Convert.ToHexString(SHA256.HashData(secret)), now.AddSeconds(-5), now.AddSeconds(110))
        { SstpEap = new ManagedNativeSstpEap(13, "user@example.test", new('E',64)) };
    var origin = new Uri(stage.Origin);
    var userEnvelope = ManagedNativeContract.Sign(user, signing);
    var stageEnvelope = ManagedNativeContract.Sign(stage, signing);
    void Verify(ManagedNativeStage s, ManagedNativeUserAuthorization u, ManagedNativeStageRequest r) =>
        ManagedNativeSstpTrust.VerifyStage(ManagedNativeContract.Sign(s, signing), ManagedNativeContract.Sign(u, signing),
            secret, r, template, settings, machine, sid, origin);
    var candidate = ManagedNativeSstpTrust.VerifyStage(stageEnvelope, userEnvelope, secret, request, template, settings, machine, sid, origin);
    Check(candidate.LeaseId == request.RequestId && candidate.SstpEap?.TypeId == 13);
    Check(candidate.SstpEap!.ToString() == "ManagedNativeSstpEap [masquée]");
    Reject(() => ManagedNativeContract.Validate(user, now));
    Reject(() => ManagedNativeContract.Validate(stage, now));
    Reject(() => ManagedNativeContract.ProfileId(p.Id, "sstp"));
    Reject(() => ManagedNativeSstpTrust.VerifyStage(stageEnvelope with { Signature = Convert.ToBase64String(new byte[64]) },
        userEnvelope, secret, request, template, settings, machine, sid, origin));
    Reject(() => ManagedNativeSstpTrust.VerifyStage(stageEnvelope, userEnvelope with { Signature = Convert.ToBase64String(new byte[64]) },
        secret, request, template, settings, machine, sid, origin));
    var changedPayload = ManagedNativeContract.Sign(stage with { SstpEap = stage.SstpEap! with { TypeId = 25 } }, signing).Payload;
    Reject(() => ManagedNativeSstpTrust.VerifyStage(stageEnvelope with { Payload = changedPayload }, userEnvelope,
        secret, request, template, settings, machine, sid, origin));
    Reject(() => Verify(stage with { LeaseId = Guid.NewGuid() }, user, request));
    Reject(() => Verify(stage, user, request with { RequestId = Guid.NewGuid() }));
    var otherMachineRequest = request with { MachineId = Guid.NewGuid() };
    Reject(() => Verify(stage, user with { RequestSha256 = ManagedNativeContract.RequestDigest(otherMachineRequest) }, otherMachineRequest));
    var otherClientRequest = request with { ClientId = "other" };
    Reject(() => Verify(stage, user with { RequestSha256 = ManagedNativeContract.RequestDigest(otherClientRequest) }, otherClientRequest));
    Reject(() => Verify(stage, user with { SubjectSid = "S-1-5-21-1-2-3-1002" }, request));
    Reject(() => Verify(stage with { SubjectSid = "S-1-5-21-1-2-3-1002" }, user, request));
    Reject(() => Verify(stage with { PolicyRevision = 6 }, user, request));
    Reject(() => Verify(stage with { Sequence = 11 }, user, request));
    Reject(() => Verify(stage with { Protocol = "ikev2" }, user, request));
    Reject(() => Verify(stage, user with { Protocol = "ikev2" }, request));
    Reject(() => Verify(stage with { SstpEap = null }, user, request));
    Reject(() => Verify(stage with { SstpEap = stage.SstpEap! with { TypeId = 0 } }, user, request));
    Verify(stage with { SstpEap = stage.SstpEap! with { TypeId = 1 } }, user, request); count++;
    Verify(stage with { SstpEap = stage.SstpEap! with { TypeId = 255 } }, user, request); count++;
    Reject(() => Verify(stage with { SstpEap = stage.SstpEap! with { TypeId = 256 } }, user, request));
    Reject(() => Verify(stage with { SstpEap = stage.SstpEap! with { TypeId = uint.MaxValue } }, user, request));
    Reject(() => Verify(stage with { SstpEap = stage.SstpEap! with { Identity = "" } }, user, request));
    Reject(() => Verify(stage with { SstpEap = stage.SstpEap! with { ConfigurationSha256 = "invalid" } }, user, request));
    Reject(() => Verify(stage with { UserName = "another" }, user, request));
    Reject(() => Verify(stage with { SecretSha256 = new('0',64) }, user, request));
    Reject(() => Verify(stage with { EndpointIp = "192.0.2.1" }, user, request));
    Reject(() => Verify(stage with { DnsServers = [] }, user, request));
    Reject(() => Verify(stage with { AllowedPrefixes = ["0.0.0.0/0"] }, user, request));
    Reject(() => Verify(stage with { ExpiresAt = now.AddSeconds(-1) }, user, request));
    int closes = 0;
    Task Close(CancellationToken token) { Check(!token.IsCancellationRequested); closes++; return Task.CompletedTask; }
    ManagedNativeSstpTrust.CloseVerifiedAsync(() => { }, Close).GetAwaiter().GetResult();
    Check(closes == 1);
    Reject(() => ManagedNativeSstpTrust.CloseVerifiedAsync(() => throw new AuthenticationException(), Close).GetAwaiter().GetResult());
    Check(closes == 2);
    Reject(() => ManagedNativeSstpTrust.CloseVerifiedAsync(() => { }, _ => throw new AuthenticationException()).GetAwaiter().GetResult());
    var authorization = new ManagedNativeDeadline(now.AddSeconds(30));
    Reject(() => ManagedNativeRas.StartAsync(stage, secret, authorization, CancellationToken.None).GetAwaiter().GetResult());
    authorization.Close();
}
{
    Check(ManagedNativeContract.Protocol("openvpn") == ManagedNativeContract.OpenVpnCandidateBuild &&
        !ManagedNativeTemplates.From([p]).Any(t => t.Protocol == "openvpn"));
    var template = new ManagedNativeTemplate("openvpn-fixture", "openvpn", p);
    var request = new ManagedNativeStageRequest("client", template.Id, "openvpn", machine, ["10.20.0.53"], Guid.NewGuid());
    var user = new ManagedNativeUserAuthorization(ManagedNativeContract.UserAuthorizationSchema, ManagedNativeContract.Mode,
        "org", "client", template.Id, machine, sid, cert, "hub", "openvpn", ManagedNativeContract.RequestDigest(request),
        null, 5, 10, now.AddSeconds(-5), now.AddSeconds(55));
    byte[] secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"u8.ToArray();
    var stage = new ManagedNativeStage(ManagedNativeContract.StageSchema, ManagedNativeContract.Mode, request.RequestId,
        "org", "client", template.Id, machine, sid, cert, "hub", "openvpn", 5, 10,
        "https://vpn.example.test:5093/", p.ServerName, p.TransportRemoteIp, 11940, "10.99.0.1", "10.99.0.0/24", "10.99.0.17",
        new('D',40), ["10.20.0.0/24"], ["10.20.0.53"], null, null, null,
        Convert.ToHexString(SHA256.HashData(secret)), now.AddSeconds(-5), now.AddSeconds(110))
        { OpenVpnServerCertificateSha256 = new('E',64) };
    var origin = new Uri(stage.Origin);
    var userEnvelope = ManagedNativeContract.Sign(user, signing);
    var stageEnvelope = ManagedNativeContract.Sign(stage, signing);
    var verified = ManagedNativeOpenVpnTrust.VerifyStage(stageEnvelope, userEnvelope, secret, request, template, settings, machine, sid, origin);
    Check(verified.AssignedClientIp == "10.99.0.17" && verified.OpenVpnServerCertificateSha256 == new string('E',64));
    Reject(() => ManagedNativeContract.Validate(stage, now));
    Reject(() => ManagedNativeContract.ValidateOpenVpnStageCandidate(stage with { OpenVpnServerCertificateSha256 = null }, now));
    Reject(() => ManagedNativeContract.ValidateOpenVpnStageCandidate(stage with { AssignedClientIp = stage.PeerIp }, now));
    Reject(() => ManagedNativeContract.ValidateOpenVpnStageCandidate(stage with { WireGuardPeerPublicKey = "other" }, now));
    var otherPin = ManagedNativeContract.Sign(stage with { OpenVpnServerCertificateSha256 = new string('F',64) }, signing).Payload;
    Reject(() => ManagedNativeOpenVpnTrust.VerifyStage(stageEnvelope with { Payload = otherPin }, userEnvelope, secret,
        request, template, settings, machine, sid, origin));
    Reject(() => ManagedNativeOpenVpnTrust.VerifyStage(stageEnvelope, userEnvelope, new byte[43], request, template, settings, machine, sid, origin));
    var tap = Guid.NewGuid();
    string profile = ManagedOpenVpnClientProfile.Render(verified, now, tap, new('C',40),
        @"C:\fixture\ca.pem", @"C:\fixture\crl.pem", @"C:\fixture\stage");
    Check(profile.Contains("peer-fingerprint EE:EE:EE", StringComparison.Ordinal));
    Check(profile.Contains("cryptoapicert " + (char)34 + "THUMB:" + new string('C',40) + (char)34, StringComparison.Ordinal));
    Check(profile.Contains("route-nopull", StringComparison.Ordinal) && profile.Contains("remote-cert-tls server", StringComparison.Ordinal));
    Check(profile.Contains("auth-user-pass 'C:/fixture/stage'", StringComparison.Ordinal) && !profile.Contains(Encoding.ASCII.GetString(secret), StringComparison.Ordinal));
    Reject(() => ManagedOpenVpnClientProfile.Render(verified, now, tap, new('C',40),
        @"C:\fixture\ca.pem", @"C:\fixture\crl.pem", @"\\host\share\stage"));
    Reject(() => ManagedOpenVpnClientProfile.Render(verified, now, tap, new('C',40),
        @"C:\fixture\ca.pem", @"C:\fixture\crl.pem", "C:\\fixture\\stage'\nup other"));
    CryptographicOperations.ZeroMemory(secret);
}
ManagedNativeTrust.PrivateRights(["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"], ["10.1.1.1"]); count++;
Reject(() => ManagedNativeTrust.PrivateRights(["172.0.0.0/8"], []));
Reject(() => ManagedNativeTrust.PrivateRights(["10.0.0.0/8"], ["192.168.0.1"]));
var deadline = new ManagedNativeDeadline(DateTimeOffset.UtcNow.AddSeconds(1)); deadline.Check(); count++;
deadline.Close(); Reject(deadline.Check); Reject(() => deadline.Set(DateTimeOffset.UtcNow.AddSeconds(1)));
Reject(() => new ManagedNativeDeadline(DateTimeOffset.UtcNow.AddSeconds(-1)));
Reject(() => new ManagedNativeDeadline(DateTimeOffset.UtcNow.AddMinutes(4)));
ManagedNativeReplay.CheckMark(5, 11, 5, 10); count++;
Reject(() => ManagedNativeReplay.CheckMark(5, 10, 5, 10));
Reject(() => ManagedNativeReplay.CheckMark(4, 12, 5, 10));
Reject(() => ManagedNativeReplay.CheckMark(6, 1, 5, 10));
Reject(() => ManagedNativeReplay.CheckMark(0, 1, 0, 0));
IntPtr replyBuffer = Marshal.AllocHGlobal(96);
try
{
    Marshal.Copy(new byte[96], 0, replyBuffer, 96);
    var peer = IPAddress.Parse("10.99.0.1"); byte[] nonce = RandomNumberGenerator.GetBytes(32);
    Marshal.WriteInt32(replyBuffer, unchecked((int)BitConverter.ToUInt32(peer.GetAddressBytes())));
    Marshal.WriteInt16(replyBuffer, 12, 32); Marshal.WriteIntPtr(replyBuffer, 16, replyBuffer + 40);
    Marshal.Copy(nonce, 0, replyBuffer + 40, 32);
    Check(IntPtr.Size == 8 && ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, peer, nonce));
    Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, IPAddress.Parse("10.99.0.3"), nonce));
    Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, peer, new byte[32]));
    Marshal.WriteInt32(replyBuffer, 4, 11010); Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, peer, nonce));
    Marshal.WriteInt32(replyBuffer, 4, 0); Marshal.WriteIntPtr(replyBuffer, 16, replyBuffer + 90);
    Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, peer, nonce));
    Marshal.WriteIntPtr(replyBuffer, 16, replyBuffer - 1); Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 96, peer, nonce));
    Check(!ManagedNativeNetwork.VerifyEcho(replyBuffer, 20, peer, nonce));
}
finally { Marshal.FreeHGlobal(replyBuffer); }
Reject(() => RasManagedProvisioning.DisableImplicitReconnect(@"C:\not-owned.pbk", "unknown", Guid.NewGuid(), Guid.NewGuid(), new Deny()));
Console.WriteLine($"PASS: {count} assertions client natif géré ; documents signés, identités, refus de droits divergents et gate. Aucune mutation OS.");
sealed class Deny : INativeAuthorization { public void Check() => throw new UnauthorizedAccessException("gate test"); }
