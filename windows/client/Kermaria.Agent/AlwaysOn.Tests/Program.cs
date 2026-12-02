using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Agent;

// LAB_ONLY: existing supervisor suite plus a single scripted adapter. Real ECDSA
// and file journals do not qualify an independent authority or a native tunnel.
if (!args.Contains("--regressions-only")) await AlwaysOnSprint122Tests.RunAsync();
int failures = 0;
foreach (var failureStage in new[] { "observe", "connect" })
{
    using var fixture = new RevalidationFixture { ClientPolicyFailure = failureStage };
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    var retry = await supervisor.StepAsync(default).WaitAsync(TimeSpan.FromSeconds(2));
    bool passed = retry == TimeSpan.FromSeconds(5) && fixture.Audit.Contains("policy_unavailable") &&
        fixture.Cleanups == (failureStage == "connect" ? 1 : 0);
    fixture.ClientPolicyFailure = null;
    passed &= await supervisor.StepAsync(default).WaitAsync(TimeSpan.FromSeconds(2)) == TimeSpan.FromSeconds(5);
    passed &= fixture.Connects == (failureStage == "connect" ? 2 : 1);
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY politique client indisponible/{failureStage} puis reprise");
    if (!passed) failures++;
}
using (var fixture = new RevalidationFixture { ClientPolicyFailure = "connect", CleanupFails = true })
{
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    bool passed = await supervisor.StepAsync(default).WaitAsync(TimeSpan.FromSeconds(2)) is null &&
        fixture.Audit.Contains("cleanup_unconfirmed") && await supervisor.StepAsync(default) is null && fixture.Connects == 1;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY politique client et nettoyage incertain");
    if (!passed) failures++;
}
using (var fixture = new RevalidationFixture())
{
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    _ = await supervisor.StepAsync(default);
    fixture.State = AlwaysOnSession.Connected;
    fixture.ClientPolicyFailure = "observe";
    bool passed = await supervisor.StepAsync(default).WaitAsync(TimeSpan.FromSeconds(2)) == TimeSpan.FromSeconds(5) && fixture.Cleanups == 0;
    fixture.ClientPolicyFailure = null;
    passed &= await supervisor.StepAsync(default) == TimeSpan.FromSeconds(5) && fixture.Connects == 1;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY politique client indisponible pendant session active");
    if (!passed) failures++;
}
foreach (var state in new[] { AlwaysOnSession.Connecting, AlwaysOnSession.Connected })
foreach (var loss in new[] { "source", "anchor", "identity", "session", "none" })
{
    using var fixture = new RevalidationFixture();
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    if (await supervisor.StepAsync(default) is null || fixture.Connects != 1)
        throw new Exception("Précondition de session gérée absente");
    fixture.State = state;
    // Hold the actual asynchronous challenge until the source has been changed.
    fixture.PendingChallenge = new(TaskCreationOptions.RunContinuationsAsynchronously);
    var step = supervisor.StepAsync(default);
    if (step.IsCompleted) throw new Exception("Le challenge ne suspend pas le cycle");
    switch (loss)
    {
        case "source": File.Delete(fixture.PolicyPath); break;
        case "anchor": fixture.AnchorAvailable = false; break;
        case "identity": fixture.Identity = new("machine", "other"); break;
        case "session": fixture.State = AlwaysOnSession.Quarantine; break;
    }
    fixture.PendingChallenge.SetResult(true);
    var result = await step;
    string? reason = loss switch {
        "source" => "policy_unavailable", "anchor" => "trust_unconfirmed",
        "identity" => "identity", "session" => "session_unconfirmed", _ => null
    };
    bool passed = reason is null
        ? result == TimeSpan.FromSeconds(5) && fixture.Cleanups == 0 && fixture.Audit.Count == 0
        : result is null && fixture.Cleanups == 1 && fixture.Audit.SequenceEqual(new[] { reason }) &&
            await supervisor.StepAsync(default) is null && fixture.Cleanups == 1;
    passed &= fixture.Connects == 1;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY {state}/{loss}");
    if (!passed) failures++;
}
foreach (bool pendingConnect in new[] { false, true })
{
    using var fixture = new RevalidationFixture { HoldConnect = pendingConnect };
    using var stop = new CancellationTokenSource();
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    var run = supervisor.RunAsync(stop.Token);
    await fixture.ConnectStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
    stop.Cancel();
    try { await run; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    bool passed = fixture.Connects == 1 && fixture.Cleanups == 1 && !fixture.CleanupTokenCancelled;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY arrêt/connexion-en-attente={pendingConnect}");
    if (!passed) failures++;
}
using (var fixture = new RevalidationFixture { CleanupFails = true })
using (var stop = new CancellationTokenSource())
{
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture);
    var run = supervisor.RunAsync(stop.Token);
    await fixture.ConnectStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
    stop.Cancel();
    try { await run; } catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    bool passed = fixture.Cleanups == 1 && fixture.Audit.Contains("cleanup_unconfirmed") &&
        await supervisor.StepAsync(default) is null && fixture.Connects == 1;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY arrêt/nettoyage-incertain");
    if (!passed) failures++;
}
using (var fixture = new RevalidationFixture { HangCleanup = true })
using (var stop = new CancellationTokenSource())
{
    // Deliberately non-cooperative backend: cancellation alone must not hang
    // the service. The test never changes Windows networking or services.
    var supervisor = new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add,
        fixture.Journal, fixture, shutdownCleanupLimit: TimeSpan.FromMilliseconds(75));
    var run = supervisor.RunAsync(stop.Token);
    await fixture.ConnectStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
    stop.Cancel();
    bool ended = false;
    try { await run.WaitAsync(TimeSpan.FromSeconds(1)); ended = true; }
    catch (OperationCanceledException) when (stop.IsCancellationRequested) { ended = true; }
    catch (TimeoutException) { }
    finally { fixture.CompleteCleanup.TrySetResult(true); }
    bool passed = ended && fixture.Cleanups == 1 &&
        fixture.LastCleanupToken.IsCancellationRequested &&
        fixture.Audit.Contains("cleanup_unconfirmed") &&
        await supervisor.StepAsync(default) is null && fixture.Connects == 1;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY arrêt/nettoyage-non-cooperatif");
    if (!passed) failures++;
}using (var fixture = new RevalidationFixture())
using (var stop = new CancellationTokenSource())
{
    stop.Cancel();
    await new AlwaysOnSupervisor(fixture, fixture, fixture.Audit.Add, fixture.Journal, fixture).RunAsync(stop.Token);
    bool passed = fixture.Connects == 0 && fixture.Cleanups == 0;
    Console.WriteLine($"{(passed ? "PASS" : "FAIL")} LAB_ONLY arrêt/sans-ressource-gérée");
    if (!passed) failures++;
}
Console.WriteLine($"Échecs de régression : {failures}");
return failures == 0 ? 0 : 1;

sealed class RevalidationFixture : IAlwaysOnPlatform, IAlwaysOnTrustAuthority, IAlwaysOnChallenge, IDisposable
{
    private readonly string directory = Path.Combine(Path.GetTempPath(), "kvp-revalidation-" + Guid.NewGuid().ToString("N"));
    private readonly byte[] pin;
    internal string PolicyPath => Path.Combine(directory, "policy.json");
    internal AlwaysOnRevisionJournal Journal { get; }
    internal AlwaysOnIdentity Identity = new("machine", "machine-1");
    internal AlwaysOnSession State = AlwaysOnSession.Disconnected;
    internal bool AnchorAvailable = true;
    internal int Connects, Cleanups;
    internal bool HoldConnect, CleanupTokenCancelled, CleanupFails, HangCleanup;
    internal string? ClientPolicyFailure;
    internal CancellationToken LastCleanupToken;
    internal TaskCompletionSource<bool> CompleteCleanup = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal TaskCompletionSource ConnectStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal List<string> Audit = [];
    internal TaskCompletionSource<bool>? PendingChallenge;

    internal RevalidationFixture()
    {
        Directory.CreateDirectory(directory);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var policy = new AlwaysOnPolicy(1, 2, "machine", "machine-1", "profile-1",
            "https://vpn.example:8443/", now.AddMinutes(-1), now.AddMinutes(5));
        var document = JsonSerializer.SerializeToUtf8Bytes(policy);
        var spki = key.ExportSubjectPublicKeyInfo();
        pin = SHA256.HashData(spki);
        File.WriteAllBytes(PolicyPath, JsonSerializer.SerializeToUtf8Bytes(new SignedAlwaysOnPolicy(document,
            key.SignData(document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), spki, 1)));
        foreach (var name in AlwaysOnRevisionJournal.FileNames)
            File.WriteAllText(Path.Combine(directory, name), AlwaysOnRevisionJournal.Genesis);
        Journal = new(directory, _ => { }); // No claim of native protected ACLs.
    }

    public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => Task.FromResult(
        File.Exists(PolicyPath) ? JsonSerializer.Deserialize<SignedAlwaysOnPolicy>(File.ReadAllBytes(PolicyPath)) : null);
    public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => Task.FromResult<AlwaysOnIdentity?>(Identity);
    public Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop) =>
        ClientPolicyFailure == "observe" ? throw new ClientPolicyUnavailableException(new IOException()) : Task.FromResult(State);
    public async Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop)
    {
        Connects++;
        ConnectStarted.TrySetResult();
        if (ClientPolicyFailure == "connect") throw new ClientPolicyUnavailableException(new IOException(), sessionMayExist: true);
        if (HoldConnect) await Task.Delay(Timeout.InfiniteTimeSpan, stop);
    }
    public async Task DisconnectAndReconcileAsync(CancellationToken stop)
    {
        Cleanups++; CleanupTokenCancelled = stop.IsCancellationRequested;
        LastCleanupToken = stop;
        if (HangCleanup) await CompleteCleanup.Task.ConfigureAwait(false);
        if (CleanupFails) throw new IOException();
    }
    public Task<AlwaysOnTrustMaterial?> VerifySourceAsync(SignedAlwaysOnPolicy snapshot, CancellationToken stop) =>
        Task.FromResult<AlwaysOnTrustMaterial?>(new(pin.ToArray(), 1));
    public Task<bool> AcceptRevisionAsync(long revision, byte[] documentHash, byte[] keyHash, CancellationToken stop) => Task.FromResult(AnchorAvailable);
    public Task<bool> VerifyAsync(AlwaysOnPolicy policy, byte[] trustedSpki, CancellationToken stop) => PendingChallenge?.Task ?? Task.FromResult(true);
    public void Dispose() => Directory.Delete(directory, recursive: true);
}
