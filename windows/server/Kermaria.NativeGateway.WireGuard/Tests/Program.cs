using System.Security.Cryptography;
using Kermaria.NativeGateway.WireGuard;
using Kermaria.NativeVpn;
using Kermaria.NativeVpn.WireGuard;
using Kermaria.NetworkAccess;
using NSec.Cryptography;

int checks = 0;
void Check(bool value, string message) { checks++; if (!value) throw new Exception(message); }
NativeBackendContext Context() => new(Guid.NewGuid(), "org-lab", "client-lab", "hub-lab", "wireguard", Guid.NewGuid(), "S-1-5-21-1-2-3-1001", new string('A',64), 1, ["10.99.0.0/16"], [], DateTimeOffset.UtcNow.AddSeconds(115), "198.18.90.2");
var options = new WireGuardBackendOptions(@"C:\LAB_ONLY\wireguard.dll", Enumerable.Repeat((byte)1,32).ToArray(), "10.254.87.1", "10.254.87.0/26", 51820, new string('B',40));
var nat = new FakeNat(); var session = new FakeSession(); byte[]? inputKey = null; int calls=0;
Task<WireGuardKeyMaterial> Generate(INativeAuthorization auth,CancellationToken ct)
{ auth.Check();using var key=Key.Create(KeyAgreementAlgorithm.X25519,new KeyCreationParameters{ExportPolicy=KeyExportPolicies.AllowPlaintextExport});var secret=key.Export(KeyBlobFormat.RawPrivateKey);inputKey=secret;return Task.FromResult(new WireGuardKeyMaterial(secret,key.PublicKey.Export(KeyBlobFormat.RawPublicKey))); }
Task<INativeSession> Start(WireGuardManagedConfiguration config, ushort port, INativeAuthorization auth, CancellationToken ct)
{
    calls++; auth.Check();
    Check(port == 51820 && config.LocalAddress.ToString() == "10.254.87.1" && config.LocalPrefixLength == 32, "configuration serveur");
    Check(config.AllowedIps.Count == 1 && config.AllowedIps[0].Network.ToString() == "10.254.87.2", "pair unique");
    Check(config.PeerPublicKey.Length == 32 && config.PrivateKey.Length == 32, "clés standard");
    return Task.FromResult<INativeSession>(session);
}
await using (var backend = new WireGuardSinglePeerBackend(options, _ => { }, nat, Start, Generate))
{
    var context = Context() with { DnsServers = ["10.99.0.53"] };
    try
    {
        await backend.StageAsync(context with { DnsServers = ["10.98.0.53"] }, new("10.254.87.2"), default);
        throw new Exception("DNS hors périmètre accepté");
    }
    catch (Exception e) when (e is UnauthorizedAccessException or InvalidDataException)
    {
        Check(calls == 0 && inputKey is null, "DNS hors droit refusé avant création de la clé");
    }
    var stage = await backend.StageAsync(context, new("10.254.87.2"), default);
    Check(stage.SecretMaterial.Length == 32 && Convert.FromBase64String(stage.WireGuardPeerPublicKey!).Length == 32, "stage keypair NSec");
    Check(inputKey!.All(b=>b==0), "copie clé serveur effacée"); CryptographicOperations.ZeroMemory(stage.SecretMaterial);
    var counters = await backend.ObservePeerAsync(context.LeaseId, default);
    Check(counters.LeaseId == context.LeaseId && counters.ClientAddress == "10.254.87.2" &&
        counters.Observation.TxBytes == 21 && counters.Observation.RxBytes == 34 &&
        counters.Observation.LastHandshake == session.Observation.LastHandshake && counters.ConfiguredPeerPublicKeySha256.Length == 64,
        "observation du pair et compteurs conservés");
    try { await backend.ObservePeerAsync(Guid.NewGuid(), default); throw new Exception("autre bail observé"); }
    catch (InvalidOperationException) { }
    session.Observation = session.Observation with { Negotiated = false, LastHandshake = null, Stage = "waiting_handshake" };
    var pending = await backend.ObservePeerAsync(context.LeaseId, default);
    Check(!pending.Observation.Negotiated && pending.Observation.LastHandshake is null &&
        pending.Observation.TxBytes == 21 && pending.Observation.RxBytes == 34, "attente conservée sans faux handshake");
    session.Observation = session.Observation with { Protocol = "other" };
    try { await backend.ObservePeerAsync(context.LeaseId, default); throw new Exception("autre protocole observé"); }
    catch (InvalidDataException) { }
    session.Observation = session.Observation with { Protocol = "wireguard" };
    session.Observation = session.Observation with { LocalAddress = "10.254.87.3" };
    try { await backend.ObservePeerAsync(context.LeaseId, default); throw new Exception("autre interface observée"); }
    catch (InvalidDataException) { }
    session.Observation = session.Observation with { LocalAddress = "10.254.87.1", InterfaceIndex = 0 };
    try { await backend.ObservePeerAsync(context.LeaseId, default); throw new Exception("index nul observé"); }
    catch (InvalidDataException) { }
    session.Observation = session.Observation with { InterfaceIndex = 42 };
    bool denied=false; try {await backend.StageAsync(Context(),new("10.254.87.3"),default);} catch(InvalidOperationException){denied=true;} Check(denied && calls==1,"deuxième pair refusé");
    denied=false; try {await backend.RenewAsync(context with {SubjectSid="S-1-5-21-1-2-3-1002"},default);} catch(UnauthorizedAccessException){denied=true;} Check(denied,"renouvellement identité refusé");
    await backend.RenewAsync(context with {ExpiresAt=DateTimeOffset.UtcNow.AddMinutes(2)},default);
    denied=false; try {await backend.StopAsync(Guid.NewGuid(),default);} catch(UnauthorizedAccessException){denied=true;} Check(denied && session.Closes==0,"arrêt autre bail refusé");
    nat.Present=false;
    for(int i=0;i<100 && session.Closes==0;i++) await Task.Delay(20);
    Check(session.Closes==1,"disparition NAT ferme session");
}
var facadeBackend = new WireGuardSinglePeerBackend(options, _ => { }, new FakeNat(),
    (c, p, a, t) => Task.FromResult<INativeSession>(new FakeSession()), Generate);
await using (var facade = new WireGuardTransportFacade(facadeBackend, _ => new("10.254.87.2")))
{
    var opened = await facade.OpenAsync(Context(), default);
    CryptographicOperations.ZeroMemory(opened.StageMaterial.SecretMaterial);
    var sample = await facade.ObservePeerAsync(opened.Holder, default);
    Check(sample.Observation.TxBytes == 21 && sample.Observation.RxBytes == 34, "facade expose les compteurs du holder");
    var foreign = new WireGuardTransportFacade(facadeBackend, _ => new("10.254.87.2"));
    try { await foreign.ObservePeerAsync(opened.Holder, default); throw new Exception("holder étranger accepté"); }
    catch (UnauthorizedAccessException) { }
    await opened.Holder.DisposeAsync();
    try { await facade.ObservePeerAsync(opened.Holder, default); throw new Exception("holder fermé accepté"); }
    catch (UnauthorizedAccessException) { }
}
var observationNat = new FakeNat();
var observationSession = new FakeSession { DuringObserve = () => observationNat.Present = false };
await using (var backend = new WireGuardSinglePeerBackend(options, _ => { }, observationNat,
    (c, p, a, t) => Task.FromResult<INativeSession>(observationSession), Generate))
{
    var context = Context();
    var stage = await backend.StageAsync(context, new("10.254.87.2"), default);
    CryptographicOperations.ZeroMemory(stage.SecretMaterial);
    try { await backend.ObservePeerAsync(context.LeaseId, default); throw new Exception("observation après retrait acceptée"); }
    catch (InvalidOperationException) { }
    Check(!observationNat.Present, "autorisation recontrôlée après la lecture asynchrone");
    await backend.StopAsync(context.LeaseId, default);
}
int keyReads=0, nativeCalls=0;
await using(var backend=new WireGuardSinglePeerBackend(options,_=>throw new UnauthorizedAccessException(),new FakeNat(),(c,p,a,t)=>{nativeCalls++;return Task.FromResult<INativeSession>(new FakeSession());},(a,t)=>{keyReads++;return Generate(a,t);}))
{
    bool denied=false;try{await backend.StageAsync(Context(),new("10.254.87.2"),default);}catch(UnauthorizedAccessException){denied=true;}
    Check(denied && keyReads==0 && nativeCalls==0,"refus avant secret/pilote");
}
var retryNat=new FakeNat();var retrySession=new FakeSession { FailClose=true };
await using(var backend=new WireGuardSinglePeerBackend(options,_=>{},retryNat,(c,p,a,t)=>Task.FromResult<INativeSession>(retrySession),Generate))
{
    var context=Context();var result=await backend.StageAsync(context,new("10.254.87.2"),default);CryptographicOperations.ZeroMemory(result.SecretMaterial);
    retryNat.Present=false;for(int i=0;i<100 && retrySession.Closes==0;i++)await Task.Delay(20);
    bool denied=false;try{await backend.StageAsync(Context(),new("10.254.87.3"),default);}catch(InvalidOperationException){denied=true;}Check(denied,"nettoyage ambigu interdit nouveau pair");
    retrySession.FailClose=false;await backend.StopAsync(context.LeaseId,default);Check(retrySession.Closes==2,"arrêt réessaie propriétaire après erreur");

    retryNat.Present = true;
    var explicitClose = Context();
    var nextStage = await backend.StageAsync(explicitClose, new("10.254.87.2"), default);
    CryptographicOperations.ZeroMemory(nextStage.SecretMaterial);
    retrySession.FailClose = true;
    try
    {
        await backend.StopAsync(explicitClose.LeaseId, default);
        throw new Exception("arrêt incomplet déclaré réussi");
    }
    catch (IOException) { }
    try
    {
        await backend.RenewAsync(explicitClose with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(60) }, default);
        throw new Exception("bail en retrait renouvelé");
    }
    catch (InvalidOperationException) { }
    retrySession.FailClose = false;
    await backend.StopAsync(explicitClose.LeaseId, default);
    Check(retrySession.Closes == 4, "seul le bail propriétaire peut réessayer après un arrêt incomplet");
}
Console.WriteLine($"PASS {checks} contrôles : NSec réel et cycle simulé ; aucun pilote, NAT ou réseau modifié.");
sealed class FakeNat : IBorrowedNativeNat { public volatile bool Present=true;public void EnsurePresent(){if(!Present)throw new InvalidOperationException("NAT disparu");} }
sealed class FakeSession : INativeSession
{
    public int Closes;public volatile bool FailClose;
    public NativeObservation Observation = new("wireguard", true, 42, "10.254.87.1", 21, 34, DateTimeOffset.UtcNow, "fixture");
    public Action? DuringObserve;
    public ValueTask DisposeAsync(){Interlocked.Increment(ref Closes);if(FailClose)throw new IOException("rollback fixture");return ValueTask.CompletedTask;}
    public Task<NativeObservation> ObserveAsync(CancellationToken ct) { DuringObserve?.Invoke(); return Task.FromResult(Observation); }
}
