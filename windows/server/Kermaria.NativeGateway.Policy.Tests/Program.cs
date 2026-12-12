using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Kermaria.NativeGateway.Policy;

if (args is ["--prove-ipsec-loopback-ingress"]) { await IpsecIngressGuestProof.Run(); return; }
if (args is ["--prove-ipsec-loopback-egress"]) { await IpsecEgressGuestProof.Run(); return; }
if (args is ["--observe-ipsec2-loopback-socket"])
{
    // Query only. No WFP rules or IPsec options are installed by this probe.
    using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
    using var peer = new UdpClient(AddressFamily.InterNetwork);
    peer.Connect((IPEndPoint)listener.Client.LocalEndPoint!);
    var observed = SocketIpsec2.Read(peer.Client);
    Console.WriteLine($"IPSEC2 apiError={observed.Error} secured={observed.Secured} encrypted={observed.Encrypted}");
    return;
}
if (args.Length != 0) { await WfpGuestProof.Run(args); return; }

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
static void Reject(Action action) { try { action(); } catch (ArgumentException) { return; } throw new Exception("Refus attendu"); }
static Ipv4Prefix P(string s) => Ipv4Prefix.Parse(s);
Check(Marshal.SizeOf<SocketIpsec2.Query>() == 152 && Marshal.SizeOf<SocketIpsec2.Result>() == 64 &&
      Marshal.OffsetOf<SocketIpsec2.Query>("FieldMask") == 144 &&
      Marshal.OffsetOf<SocketIpsec2.Result>("QuickMode") == 32, "Win64 IPsec2 socket query layout");
var layout = new SocketIpsec2.Result { Protocol = 2, Flags = 3, MainMode = 5, QuickMode = 6, LookupContext = Guid.NewGuid() };
var socketIdentity = SocketIpsec2.Interpret(layout, 64);
Check(socketIdentity.Secured && socketIdentity.Encrypted && socketIdentity.MainModeSaId == 5 && socketIdentity.QuickModeSaId == 6 &&
    socketIdentity.LookupContext == layout.LookupContext, "IPsec2 preserves socket association metadata");
Check(SocketIpsec2.Interpret(layout, 24).QuickModeSaId is null, "truncated IPsec1 result does not report IPsec2 identifiers");
Console.WriteLine("PASS 3 observations IPsec2 sur fixtures");
var plan = new NativePolicyPlan(new[] { P("10.210.0.0/24"), P("10.211.0.0/24") }, new[] { P("10.244.25.0/30") });
Check(plan.Baseline.Count == 6 && plan.Baseline.All(x => !x.Permit), "baseline");
var rules = plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 443, 1);
Check(rules.Count == 6 && rules.All(x => x.Permit), "permis");
Check(rules.Count(x => x.Layer == PolicyLayer.Forward) == 2, "sens aller retour");
Check(rules.Count(x => x.Protocol == 1 && x.IcmpType is 0 or 8) == 2, "ICMP limité");
Check(rules.Single(x => x.Protocol == 6).LocalPort == 443, "port contrôle");
Reject(() => P("10.210.0.1/24"));
Reject(() => new NativePolicyPlan(Array.Empty<Ipv4Prefix>(), new[] { P("10.244.25.0/30") }));
Reject(() => new NativePolicyPlan(new[] { P("10.244.25.0/24") }, new[] { P("10.244.25.0/30") }));
Reject(() => new NativePolicyPlan(new[] { P("10.210.0.0/24"), P("10.210.0.0/25") }, new[] { P("10.244.25.0/30") }));
Reject(() => plan.BuildClientPermit(P("10.210.0.0/32"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.255/32"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.0/24"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("10.211.0.0/24") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("10.244.25.0/30") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("0.0.0.0/0") }, P("192.168.77.1/32"), 443, 1));
Reject(() => plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 0, 1));
Console.WriteLine("PASS plan WFP : 16 vérifications de politique et refus, aucune mutation native");

var ok = new FakeSession();
TransactionalPolicy.Apply(ok, plan.Baseline, new Allow());
Check(ok.Begins == 1 && ok.Commits == 1 && ok.Aborts == 0 && ok.Adds == 6, "transaction commit");
var fail = new FakeSession { FailAt = 2 };
try { TransactionalPolicy.Apply(fail, plan.Baseline, new Allow()); throw new Exception("échec attendu"); } catch (InvalidOperationException) { }
Check(fail.Aborts == 1 && fail.Commits == 0, "transaction abort");
var doubleFail = new FakeSession { FailAt = 1, FailAbort = true };
try { TransactionalPolicy.Apply(doubleFail, plan.Baseline, new Allow()); throw new Exception("agrégat attendu"); } catch (AggregateException e) { Check(e.InnerExceptions.Count == 2, "deux erreurs"); }
var denied = new FakeSession();
try { TransactionalPolicy.Apply(denied, plan.Baseline, new Deny()); throw new Exception("refus attendu"); } catch (UnauthorizedAccessException) { }
Check(denied.Begins == 0, "refus avant transaction");
Console.WriteLine("PASS transactions simulées : succès, échec et abort, double échec, autorisation refusée");

if (IntPtr.Size != 8) throw new PlatformNotSupportedException("ABI x64 attendue.");
Check(System.Runtime.InteropServices.Marshal.SizeOf<WfpNative.Filter>() == 200, "taille managée FWPM_FILTER0 x64");
Check(System.Runtime.InteropServices.Marshal.OffsetOf<WfpNative.Filter>(nameof(WfpNative.Filter.Context)).ToInt32() == 152, "offset managé contexte FWPM_FILTER0");
Check(System.Runtime.InteropServices.Marshal.SizeOf<WfpNative.V4AddressAndMask>() == 8, "taille masque IPv4");
Console.WriteLine("PASS contrôles managés ABI x64 (comparaison C/SDK natif non effectuée)");

Reject(() => plan.BuildClientPermit(P("10.210.0.2/32"), new[] { P("192.168.77.0/24") }, P("192.168.77.1/32"), 443, 0));
Check(rules.All(r => r.InterfaceLuid == 1), "LUID chaque permis");
Check(rules.Count(r => r.InterfaceIsDestination) == 1, "retour interface destination");
Reject(() => new NativePeerBinding(P("10.210.0.2/32"), 0, new string('A',64)));
Reject(() => new NativePeerBinding(P("10.210.0.2/32"), 1, "non_atteste"));
var binding = new NativePeerBinding(P("10.210.0.2/32"), 1, new string('a',64));
var attestor = new BindingAttestor(); binding.Check(attestor);
Check(attestor.Calls == 2 && binding.PrincipalCertificateSha256 == new string('A',64), "attestation tuple explicite");
Console.WriteLine("PASS LUID obligatoire et contrat d'attestation principal/session");
var expiredResource = new LeaseResource();
using (var expired = NativePeerLease.Open(binding, new BindingAttestor(), TimeSpan.FromMilliseconds(50), () => expiredResource, CancellationToken.None))
    await expired.Completion.WaitAsync(TimeSpan.FromSeconds(3));
Check(expiredResource.Disposals == 1, "expiration ferme la ressource");
var revokedResource = new LeaseResource(); var revocable = new RevocableAttestor();
using (var revoked = NativePeerLease.Open(binding, revocable, TimeSpan.FromMinutes(1), () => revokedResource, CancellationToken.None))
{
    revocable.Revoked = true;
    await revoked.Completion.WaitAsync(TimeSpan.FromSeconds(3));
    Check(revoked.Failure is UnauthorizedAccessException, "révocation observée");
}
Check(revokedResource.Disposals == 1, "révocation ferme la ressource");
Console.WriteLine("PASS cycle permis : expiration et révocation ferment la ressource simulée");
try { using var deniedNative = WindowsWfpBackend.CreateBaseline(plan, Guid.NewGuid(), Guid.NewGuid(), new Deny()); throw new Exception("refus natif attendu"); } catch (UnauthorizedAccessException) { }
Reject(() => WindowsWfpBackend.Inspect(new WfpBaselineReceipt(Guid.NewGuid(), Guid.NewGuid(), "x", "x", [])));
Console.WriteLine("PASS refus backend avant ouverture WFP : autorisation et reçu incomplet");
var hubPlan = new NativePolicyPlan(new[] { P("10.244.25.64/26"), P("10.244.25.128/26") }, new[] { P("10.244.25.0/30") }, new[] { P("10.244.25.65/32"), P("10.244.25.129/32") });
var bootstrap = hubPlan.BuildBootstrap(P("10.244.25.66/32"), P("10.244.25.65/32"), 5093, 1);
Check(bootstrap.Count == 1 && bootstrap[0].Layer == PolicyLayer.InboundTransport && bootstrap[0].Protocol == 6 && bootstrap[0].LocalPort == 5093 && bootstrap[0].InterfaceLuid == 1 && bootstrap[0].IcmpType is null, "bootstrap seulement contrôle natif TCP5093");
Check(hubPlan.BuildBootstrap(P("10.244.25.66/32"), P("10.244.25.65/32"), 24443, 1).Single().LocalPort == 24443,
    "le bootstrap n’autorise que le port explicitement configuré");
Check(hubPlan.BuildClientPermit(P("10.244.25.130/32"), new[] { P("192.168.77.0/24") }, P("10.244.25.129/32"), 5093, 1).Count == 6, "passerelle explicite dans pool WG acceptée");
Reject(() => hubPlan.BuildBootstrap(P("10.244.25.66/32"), P("10.244.25.129/32"), 5093, 1));
Reject(() => hubPlan.BuildBootstrap(P("10.244.25.66/32"), P("10.244.25.67/32"), 5093, 1));
Reject(() => hubPlan.BuildBootstrap(P("10.244.25.66/32"), P("10.244.25.65/32"), 0, 1));
Reject(() => hubPlan.BuildClientPermit(P("10.244.25.66/32"), new[] { P("192.168.77.0/24") }, P("10.244.25.67/32"), 5093, 1));
Console.WriteLine("PASS bootstrap5093 et sous-blocs hub disjoints avec exclusion legacy/30");
sealed class Allow : IServerAuthorization { public void Check() { } }
sealed class Deny : IServerAuthorization { public void Check() => throw new UnauthorizedAccessException(); }
sealed class FakeSession : IPolicySession
{
    public int Begins, Adds, Commits, Aborts;
    public int FailAt;
    public bool FailAbort;
    public void Begin() => Begins++;
    public void Add(PolicyRule rule) { Adds++; if (Adds == FailAt) throw new InvalidOperationException("ajout"); }
    public void Commit() => Commits++;
    public void Abort() { Aborts++; if (FailAbort) throw new InvalidOperationException("abort"); }
    public void Dispose() { }
}



sealed class BindingAttestor : IServerPeerAuthorization
{
    public int Calls;
    public void Check() => Calls++;
    public void CheckBinding(Ipv4Prefix client, ulong luid, string principal)
    {
        if (client != Ipv4Prefix.Parse("10.210.0.2/32") || luid != 1 || principal != new string('A',64)) throw new UnauthorizedAccessException();
        Calls++;
    }
}
sealed class LeaseResource : IDisposable { public int Disposals; public void Dispose() => Interlocked.Increment(ref Disposals); }
sealed class RevocableAttestor : IServerPeerAuthorization
{
    public volatile bool Revoked;
    public void Check() { if (Revoked) throw new UnauthorizedAccessException(); }
    public void CheckBinding(Ipv4Prefix client, ulong luid, string principal) => Check();
}



