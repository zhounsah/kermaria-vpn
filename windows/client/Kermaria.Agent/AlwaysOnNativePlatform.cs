namespace Kermaria.Agent;

// A future installed authority must hold protected handles to all source files and
// ancestors, independently pin the signer, and provide rollback-resistant state.
// WithBindingAsync must prevent or fence changes to the authenticated policy,
// identity, managed journal and complete access-profile inputs for the entire
// callback, including the engine's repeated profile reads and all their writers.
// The authority must verify that the current signed policy and authenticated
// identity exactly match the supplied policy, invoke the callback at most once,
// and keep the binding valid throughout it. A simple before/after comparison is
// not a substitute. No implementation of this authority is installed.
internal interface IAlwaysOnNativeAuthority : IAlwaysOnTrustAuthority
{
    Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop);
    Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop);
    Task<T> WithBindingAsync<T>(AlwaysOnPolicy policy, Func<CancellationToken, Task<T>> action, CancellationToken stop);
}

internal interface IAlwaysOnNativeEngine
{
    Task ConnectOwnedAsync(AlwaysOnPolicy policy, Guid sessionId, CancellationToken stop);
    Task<AlwaysOnSession> ObserveOwnedAsync(AlwaysOnPolicy policy, Guid? sessionId, CancellationToken stop);
    Task DisconnectOwnedAsync(Guid sessionId, CancellationToken stop);
}

// This adapter is intentionally not registered in Program: it requires the missing
// installed authority above. Never adopt or tear down a session owned by IPC.
internal sealed class AlwaysOnNativePlatform(IAlwaysOnNativeAuthority authority, IAlwaysOnNativeEngine engine) : IAlwaysOnPlatform
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private Guid? owned;
    private bool uncertain;

    public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => authority.ReadPolicyAsync(stop);
    public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => authority.ReadIdentityAsync(stop);

    public async Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (owned is not null || uncertain) throw new InvalidOperationException("Session Always On non réconciliée.");
            await authority.WithBindingAsync(policy, async token =>
            {
                if (await engine.ObserveOwnedAsync(policy, null, token).ConfigureAwait(false) != AlwaysOnSession.Disconnected)
                    throw new InvalidOperationException("Session concurrente ou état inconnu.");
                var id = Guid.NewGuid();
                owned = id; // Set before invoking the engine: cancellation can leave native work running.
                uncertain = true;
                try { await engine.ConnectOwnedAsync(policy, id, token).ConfigureAwait(false); }
                catch (ClientPolicyUnavailableException error) when (!error.SessionMayExist)
                {
                    owned = null;
                    uncertain = false;
                    throw;
                }
                if (await engine.ObserveOwnedAsync(policy, id, token).ConfigureAwait(false) != AlwaysOnSession.Connected)
                    throw new InvalidOperationException("Session non confirmée.");
                return true;
            }, stop).ConfigureAwait(false);
            uncertain = false;
        }
        finally { gate.Release(); }
    }

    public async Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (uncertain) return AlwaysOnSession.Unknown;
            return await authority.WithBindingAsync(policy,
                token => engine.ObserveOwnedAsync(policy, owned, token), stop).ConfigureAwait(false);
        }
        finally { gate.Release(); }
    }

    public async Task DisconnectAndReconcileAsync(CancellationToken stop)
    {
        await gate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            if (owned is not { } id)
            {
                if (uncertain) throw new InvalidOperationException("Propriété non confirmée.");
                return;
            }
            uncertain = true;
            await engine.DisconnectOwnedAsync(id, stop).ConfigureAwait(false);
            owned = null;
            uncertain = false;
        }
        finally { gate.Release(); }
    }
}
