using Kermaria.Agent;

var policy = new AlwaysOnPolicy(1, 1, "machine", "id", "profile", "https://example.test:443/", DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(5));
foreach (var changed in new[] { "identity", "policy", "profile" })
{
    var authority = new Authority { Changed = changed };
    var engine = new Engine();
    var adapter = new AlwaysOnNativePlatform(authority, engine);
    await ExpectFailure(() => adapter.RequestConnectAsync(policy, default));
    Check(engine.Connects == 0, changed + " admitted");
}
foreach (var changed in new[] { "identity", "policy", "profile" })
{
    var authority = new Authority();
    var engine = new Engine { Hold = new(TaskCreationOptions.RunContinuationsAsynchronously), Entered = new(TaskCreationOptions.RunContinuationsAsynchronously) };
    var adapter = new AlwaysOnNativePlatform(authority, engine);
    var connect = adapter.RequestConnectAsync(policy, default);
    await engine.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
    var change = authority.ChangeAsync(changed);
    Check(!change.IsCompleted, changed + " changed during guarded connection");
    engine.Hold.SetResult();
    await connect;
    await change;
    await ExpectFailure(() => adapter.ReadSessionAsync(policy, default));
    await adapter.DisconnectAndReconcileAsync(default);
    Check(engine.Disconnects == 1, changed + " cleanup");
}
{
    var engine = new Engine { Foreign = true };
    var adapter = new AlwaysOnNativePlatform(new Authority(), engine);
    await ExpectFailure(() => adapter.RequestConnectAsync(policy, default));
    Check(engine.Connects == 0 && engine.Disconnects == 0, "foreign session touched");
}
{
    var engine = new Engine();
    var adapter = new AlwaysOnNativePlatform(new Authority(), engine);
    await adapter.RequestConnectAsync(policy, default);
    Check(await adapter.ReadSessionAsync(policy, default) == AlwaysOnSession.Connected, "owned connection");
    await adapter.DisconnectAndReconcileAsync(default);
    Check(engine.Connects == 1 && engine.Disconnects == 1 && engine.Id is null, "owned cleanup");
}
foreach (bool sessionMayExist in new[] { false, true })
{
    var engine = new Engine { PolicyFailure = sessionMayExist ? "after" : "before" };
    var adapter = new AlwaysOnNativePlatform(new Authority(), engine);
    try { await adapter.RequestConnectAsync(policy, default).WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("Policy refusal missing"); }
    catch (ClientPolicyUnavailableException error) { Check(error.SessionMayExist == sessionMayExist, "policy refusal ownership"); }
    await adapter.DisconnectAndReconcileAsync(default).WaitAsync(TimeSpan.FromSeconds(2));
    Check(engine.Disconnects == (sessionMayExist ? 1 : 0), "policy refusal cleanup");
    engine.PolicyFailure = null;
    await adapter.RequestConnectAsync(policy, default).WaitAsync(TimeSpan.FromSeconds(2));
    await adapter.DisconnectAndReconcileAsync(default).WaitAsync(TimeSpan.FromSeconds(2));
}
{
    var engine = new Engine { FailConnect = true, FailDisconnect = true };
    var adapter = new AlwaysOnNativePlatform(new Authority(), engine);
    await ExpectFailure(() => adapter.RequestConnectAsync(policy, default));
    Check(await adapter.ReadSessionAsync(policy, default) == AlwaysOnSession.Unknown, "uncertain connect");
    await ExpectFailure(() => adapter.DisconnectAndReconcileAsync(default));
    await ExpectFailure(() => adapter.RequestConnectAsync(policy, default));
    Check(engine.Connects == 1, "reconnected after uncertain cleanup");
}
{
    var engine = new Engine();
    var adapter = new AlwaysOnNativePlatform(new Authority { FailAfterCallback = true }, engine);
    await ExpectFailure(() => adapter.RequestConnectAsync(policy, default));
    Check(await adapter.ReadSessionAsync(policy, default) == AlwaysOnSession.Unknown, "authority release uncertainty");
    await adapter.DisconnectAndReconcileAsync(default);
    Check(engine.Disconnects == 1, "release failure cleanup");
}
Console.WriteLine("PASS: 10 adapter scenarios; authority and engine are test doubles, no native VPN");

static void Check(bool value, string message) { if (!value) throw new Exception(message); }
static async Task ExpectFailure(Func<Task> action)
{
    try { await action(); } catch (InvalidOperationException) { return; }
    throw new Exception("Expected refusal");
}

sealed class Authority : IAlwaysOnNativeAuthority
{
    internal string? Changed;
    internal bool FailAfterCallback;
    private readonly SemaphoreSlim guard = new(1, 1);
    internal async Task ChangeAsync(string value) { await guard.WaitAsync(); try { Changed = value; } finally { guard.Release(); } }
    public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => Task.FromResult<SignedAlwaysOnPolicy?>(null);
    public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => Task.FromResult<AlwaysOnIdentity?>(null);
    public Task<AlwaysOnTrustMaterial?> VerifySourceAsync(SignedAlwaysOnPolicy snapshot, CancellationToken stop) => Task.FromResult<AlwaysOnTrustMaterial?>(null);
    public Task<bool> AcceptRevisionAsync(long revision, byte[] documentHash, byte[] keyHash, CancellationToken stop) => Task.FromResult(false);
    public async Task<T> WithBindingAsync<T>(AlwaysOnPolicy policy, Func<CancellationToken, Task<T>> action, CancellationToken stop)
    {
        await guard.WaitAsync(stop);
        try
        {
            if (Changed is not null) throw new InvalidOperationException(Changed);
            var result = await action(stop);
            if (FailAfterCallback) throw new InvalidOperationException("release unconfirmed");
            return result;
        }
        finally { guard.Release(); }
    }
}
sealed class Engine : IAlwaysOnNativeEngine
{
    internal bool Foreign, FailConnect, FailDisconnect;
    internal string? PolicyFailure;
    internal int Connects, Disconnects;
    internal Guid? Id;
    internal TaskCompletionSource? Hold, Entered;
    public async Task ConnectOwnedAsync(AlwaysOnPolicy policy, Guid sessionId, CancellationToken stop)
    {
        Connects++;
        if (PolicyFailure == "before") throw new ClientPolicyUnavailableException(new IOException());
        Id = sessionId;
        if (PolicyFailure == "after") throw new ClientPolicyUnavailableException(new IOException(), sessionMayExist: true);
        if (FailConnect) throw new InvalidOperationException("uncertain");
        Entered?.SetResult();
        if (Hold is not null) await Hold.Task.WaitAsync(stop);
    }
    public Task<AlwaysOnSession> ObserveOwnedAsync(AlwaysOnPolicy policy, Guid? sessionId, CancellationToken stop) =>
        Task.FromResult(Foreign ? AlwaysOnSession.Unknown : sessionId is null && Id is null ? AlwaysOnSession.Disconnected : sessionId == Id ? AlwaysOnSession.Connected : AlwaysOnSession.Unknown);
    public Task DisconnectOwnedAsync(Guid sessionId, CancellationToken stop)
    {
        Disconnects++;
        if (FailDisconnect || sessionId != Id) throw new InvalidOperationException("uncertain cleanup");
        Id = null;
        return Task.CompletedTask;
    }
}
