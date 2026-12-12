using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.WireGuard;

public sealed record WireGuardOpenResult(WireGuardTransportHolder Holder, NativeBackendStage StageMaterial);

public sealed class WireGuardTransportHolder : IAsyncDisposable
{
    internal readonly WireGuardTransportFacade Owner;
    internal readonly string AssignedClientIp;
    internal bool Closed;
    public Guid LeaseId { get; }
    internal WireGuardTransportHolder(WireGuardTransportFacade owner, Guid leaseId, string assignedClientIp)
        => (Owner, LeaseId, AssignedClientIp) = (owner, leaseId, assignedClientIp);
    public ValueTask DisposeAsync() => new(Owner.CloseAsync(this, CancellationToken.None));
    public override string ToString() => "WireGuardTransportHolder { opaque }";
}

/// <summary>Host-facing facade. Allocation and authenticated admission are supplied by the trusted Host.
/// The observed crypto identity is a WireGuard peer key, never a user SID or mTLS certificate assertion.</summary>
public sealed class WireGuardTransportFacade(WireGuardSinglePeerBackend backend,
    Func<NativeBackendContext, WireGuardPeerAssignment> allocate) : IAsyncDisposable
{
    public async Task<WireGuardOpenResult> OpenAsync(NativeBackendContext context, CancellationToken ct)
    {
        var assignment = allocate(context);
        var stage = await backend.StageAsync(context, assignment, ct).ConfigureAwait(false);
        return new(new(this, context.LeaseId, stage.AssignedClientIp!), stage);
    }
    public Task<WireGuardPeerObservation> ObservePeerAsync(WireGuardTransportHolder holder, CancellationToken ct)
    { Check(holder); return backend.ObservePeerAsync(holder.LeaseId, ct); }
    public Task<WireGuardNativeBinding> ObservePendingAsync(WireGuardTransportHolder holder, CancellationToken ct)
    { Check(holder); return backend.ObserveBindingAsync(holder.LeaseId, holder.AssignedClientIp, ct); }
    public Task<WireGuardNativeBinding> ObserveAsync(WireGuardTransportHolder holder, string nativeClientIp, CancellationToken ct)
    { Check(holder); return backend.ObserveBindingAsync(holder.LeaseId, nativeClientIp, ct); }
    public Task<WireGuardNativeBinding> ConfirmAsync(WireGuardTransportHolder holder, NativeBackendContext activeContext, CancellationToken ct)
    {
        Check(holder); if (activeContext.LeaseId != holder.LeaseId) throw new UnauthorizedAccessException("Contexte d'un autre holder.");
        return backend.ConfirmAsync(activeContext, holder.AssignedClientIp, ct);
    }
    public Task RenewAsync(WireGuardTransportHolder holder, NativeBackendContext activeContext, CancellationToken ct)
    {
        Check(holder); if (activeContext.LeaseId != holder.LeaseId) throw new UnauthorizedAccessException("Contexte d'un autre holder.");
        return backend.RenewAsync(activeContext, ct);
    }
    public async Task CloseAsync(WireGuardTransportHolder holder, CancellationToken ct)
    {
        if (!ReferenceEquals(holder.Owner, this)) throw new UnauthorizedAccessException("Holder d'un autre fournisseur.");
        if (holder.Closed) return;
        await backend.StopAsync(holder.LeaseId, ct).ConfigureAwait(false); holder.Closed = true;
    }
    private void Check(WireGuardTransportHolder holder)
    { if (holder is null || !ReferenceEquals(holder.Owner, this) || holder.Closed) throw new UnauthorizedAccessException("Holder WireGuard non détenu."); }
    public ValueTask DisposeAsync() => backend.DisposeAsync();
}
