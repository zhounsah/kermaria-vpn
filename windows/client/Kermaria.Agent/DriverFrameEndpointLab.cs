using System.IO;
using System.Diagnostics;

namespace Kermaria.Agent;

// LAB_ONLY candidate for the synchronous, non-pending data IOCTL contract.
// The trial kernel accepts these codes only for a current committed owner.
// The caller keeps the bound control handle alive until both pumps drain.
internal sealed class DriverFrameEndpointLab : ILabFrameEndpoint, IAsyncDisposable
{
    private const uint DeviceType = 0x22, MethodBuffered = 0;
    private const uint FileReadData = 1, FileWriteData = 2;
    internal const uint TxPullCode = (DeviceType << 16) | (FileReadData << 14) | (0x800u << 2) | MethodBuffered;
    internal const uint RxPushCode = (DeviceType << 16) | (FileWriteData << 14) | (0x801u << 2) | MethodBuffered;
    private static readonly TimeSpan EmptyDelay = TimeSpan.FromMilliseconds(10);
    private readonly IDriverControlIoLab io;
    private readonly byte[] instanceId, organizationTag, txRequest;
    private readonly ulong generation;
    private readonly object sync = new();
    private readonly CancellationTokenSource stop = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TaskCompletionSource? disposal;
    private bool txActive, rxActive;
    private long txIoStarted, rxIoStarted;
    private int closed;
    public FrameBridgeBinding Binding { get; }
    internal bool UsesControl(IDriverControlIoLab control) => Volatile.Read(ref closed) == 0 && ReferenceEquals(io, control);
    internal bool DirectionResponsive(bool tx)
    {
        if (Volatile.Read(ref closed) != 0) return false;
        var started = Volatile.Read(ref (tx ? ref txIoStarted : ref rxIoStarted));
        return started == 0 || Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(1);
    }

    internal DriverFrameEndpointLab(IDriverControlIoLab io, DriverIdentityLab identity,
        string organization, string hub, string session)
    {
        this.io = io ?? throw new ArgumentNullException(nameof(io));
        ArgumentNullException.ThrowIfNull(identity);
        organizationTag = OrganizationTagLab.ForId(organization);
        instanceId = identity.InstanceId.ToArray();
        generation = identity.Generation;
        Binding = new FrameBridgeBinding(Convert.ToHexString(instanceId), organization, hub, session, generation);
        if (!Binding.Valid || instanceId.Length != 16 || instanceId.All(b => b == 0) ||
            identity.Mac.Length != 6 || generation == 0)
            throw new ArgumentException("Liaison pilote LAB_ONLY invalide");
        txRequest = DriverProtocolLab.TxPull(instanceId, organizationTag, generation);
    }

    public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
    {
        Enter(tx: true, token);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            await Task.Yield();
            var output = new byte[DriverProtocolLab.MaximumAccessFrame];
            while (true)
            {
                linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                // A synchronous IOCTL cannot be interrupted mid-call. Disposal
                // waits for this operation; a late reply is never handed onward.
                Volatile.Write(ref txIoStarted, Stopwatch.GetTimestamp());
                uint written;
                try { written = io.Call(TxPullCode, txRequest, output); }
                finally { Volatile.Write(ref txIoStarted, 0); }
                linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                if (written == 0)
                {
                    await Task.Delay(EmptyDelay, linked.Token).ConfigureAwait(false);
                    continue;
                }
                if (written is < DriverProtocolLab.MinimumFrame or > DriverProtocolLab.MaximumAccessFrame)
                    throw new InvalidDataException("Taille TX pilote invalide");
                var frame = output.AsSpan(0, checked((int)written));
                if (!DriverProtocolLab.IsUntaggedAccessFrame(frame))
                    throw new InvalidDataException("Trame TX access invalide ou VLAN non autorise");
                return frame.ToArray();
            }
        }
        finally { Leave(tx: true); }
    }

    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        Enter(tx: false, token);
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
            if (!DriverProtocolLab.IsUntaggedAccessFrame(frame.Span))
                throw new InvalidDataException("Taille RX pilote invalide");
            var request = DriverProtocolLab.RxPush(instanceId, organizationTag, generation, frame.Span);
            Volatile.Write(ref rxIoStarted, Stopwatch.GetTimestamp());
            try { _ = io.Call(RxPushCode, request, null); }
            finally { Volatile.Write(ref rxIoStarted, 0); }
            // This cannot undo a kernel-side enqueue that already happened.
            // It prevents reporting a late success after local revocation.
            linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
            return ValueTask.CompletedTask;
        }
        finally { Leave(tx: false); }
    }

    private void Enter(bool tx, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        lock (sync)
        {
            ThrowIfClosed();
            if (tx ? txActive : rxActive) throw new InvalidOperationException("Direction IOCTL déjà utilisée");
            if (tx) txActive = true; else rxActive = true;
        }
    }
    private void Leave(bool tx)
    {
        lock (sync)
        {
            if (tx) txActive = false; else rxActive = false;
            if (closed != 0 && !txActive && !rxActive) drained.TrySetResult();
        }
    }
    private void ThrowIfClosed()
    { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(DriverFrameEndpointLab)); }
    // This endpoint borrows the authenticated handle. Only its session may
    // close that handle, after this same completion has drained both directions.
    public ValueTask DisposeAsync()
    {
        TaskCompletionSource completion;
        lock (sync)
        {
            if (disposal is not null) return new ValueTask(disposal.Task);
            disposal = completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Volatile.Write(ref closed, 1);
            if (!txActive && !rxActive) drained.TrySetResult();
        }
        _ = CancelAndDrainAsync(completion);
        return new ValueTask(completion.Task);
    }
    private async Task CancelAndDrainAsync(TaskCompletionSource completion)
    {
        Exception? failure = null;
        try { stop.Cancel(); } catch (Exception error) { failure = error; }
        await drained.Task.ConfigureAwait(false);
        stop.Dispose();
        if (failure is null) completion.TrySetResult(); else completion.TrySetException(failure);
    }
}
