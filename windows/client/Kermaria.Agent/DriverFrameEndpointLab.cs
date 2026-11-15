using System.IO;
using System.Diagnostics;
using System.Buffers;
using System.ComponentModel;

namespace Kermaria.Agent;

// LAB_ONLY candidate for the synchronous, non-pending data IOCTL contract.
// The trial kernel accepts these codes only for a current committed owner.
// The caller keeps the bound control handle alive until both pumps drain.
internal sealed class DriverFrameEndpointLab : ILabBatchFrameEndpoint, IAsyncDisposable
{
    private const uint DeviceType = 0x22, MethodBuffered = 0;
    private const uint FileReadData = 1, FileWriteData = 2;
    internal const uint TxPullCode = (DeviceType << 16) | (FileReadData << 14) | (0x800u << 2) | MethodBuffered;
    internal const uint RxPushCode = (DeviceType << 16) | (FileWriteData << 14) | (0x801u << 2) | MethodBuffered;
    private static readonly TimeSpan LegacyEmptyDelay = TimeSpan.FromMilliseconds(10);
    private static readonly TimeSpan SaturationDelay = TimeSpan.FromMilliseconds(1);
    private readonly IDriverControlIoLab io;
    private readonly byte[] instanceId, organizationTag, txRequest;
    private readonly ulong generation;
    private readonly DriverDataV2Options? options;
    private readonly EventWaitHandle? notification;
    private readonly object sync = new();
    private readonly CancellationTokenSource stop = new();
    private readonly TaskCompletionSource drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private TaskCompletionSource? disposal;
    private bool txActive, rxActive;
    private long txIoStarted, rxIoStarted;
    private int txFrameHint = DriverDataV2Lab.MaxFrame;
    private int closed;
    public FrameBridgeBinding Binding { get; }
    internal bool BatchEnabled => notification is not null;
    internal int BatchFrameLimit => BatchEnabled ? options!.BatchFrames : 1;
    internal bool UsesControl(IDriverControlIoLab control) => Volatile.Read(ref closed) == 0 && ReferenceEquals(io, control);
    internal bool DirectionResponsive(bool tx)
    {
        if (Volatile.Read(ref closed) != 0) return false;
        var started = Volatile.Read(ref (tx ? ref txIoStarted : ref rxIoStarted));
        return started == 0 || Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(1);
    }

    internal DriverFrameEndpointLab(IDriverControlIoLab io, DriverIdentityLab identity,
        string organization, string hub, string session, DriverDataV2Options? options = null)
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
        this.options = options;
        if (options?.Enabled == true)
        {
            if (options.BatchFrames is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(options));
            notification = options.EventFactory?.Invoke() ?? new EventWaitHandle(false, EventResetMode.ManualReset);
            try
            {
                var handle = unchecked((ulong)notification.SafeWaitHandle.DangerousGetHandle().ToInt64());
                _ = io.Call(DriverDataV2Lab.NotifyCode, DriverDataV2Lab.Request(3, instanceId, organizationTag, generation, handle: handle), null);
            }
            catch { notification.Dispose(); throw; }
        }
    }

    public async ValueTask<byte[]?> ReadAsync(CancellationToken token)
    {
        if (notification is not null)
        {
            using var batch = await ReadBatchAsync(1, token).ConfigureAwait(false);
            return batch.Frames[0].ToArray();
        }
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
                    await Task.Delay(LegacyEmptyDelay, linked.Token).ConfigureAwait(false);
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
        if (notification is not null) return WriteBatchAsync([frame], token);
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

    public async ValueTask<LabFrameBatch> ReadBatchAsync(int maximumFrames, CancellationToken token)
    {
        if (maximumFrames is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(maximumFrames));
        if (notification is null) return LabFrameBatch.Single((await ReadAsync(token).ConfigureAwait(false))!);
        Enter(tx: true, token);
        byte[]? output = null;
        var buffered = io as IDriverControlBufferIoLab;
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            await Task.Yield();
            var limit = Math.Min(maximumFrames, options!.BatchFrames);
            var request = DriverDataV2Lab.Request(1, instanceId, organizationTag, generation, (uint)limit);
            int capacity = 16 + limit * (4 + txFrameHint);
            while (true)
            {
                // The kernel event is level-triggered by queue occupancy. Waiting
                // first avoids a full buffered IOCTL for every empty/drained queue.
                await WaitForEventAsync(notification, linked.Token).ConfigureAwait(false);
                linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                output ??= buffered is null ? new byte[capacity] : ArrayPool<byte>.Shared.Rent(capacity);
                Volatile.Write(ref txIoStarted, Stopwatch.GetTimestamp());
                uint written;
                try { written = buffered is null ? io.Call(DriverDataV2Lab.TxCode, request, output) : buffered.CallBuffered(DriverDataV2Lab.TxCode, request, request.Length, output, capacity); }
                catch (IOException error) when (error.InnerException is Win32Exception { NativeErrorCode: 122 } &&
                    capacity < 16 + limit * (4 + DriverDataV2Lab.MaxFrame))
                {
                    // SHORT is non-consuming in KVD2. Grow once, then retry the
                    // same current queue; security refusals never enter this path.
                    if (buffered is not null) ArrayPool<byte>.Shared.Return(output, clearArray: true);
                    output = null;
                    capacity = 16 + limit * (4 + DriverDataV2Lab.MaxFrame);
                    continue;
                }
                finally { Volatile.Write(ref txIoStarted, 0); }
                linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                if (written > capacity) throw new InvalidDataException("Réponse TX supérieure à la capacité");
                var frames = DriverDataV2Lab.ParseReply(output, written, 1, limit);
                if (frames.Length != 0)
                {
                    txFrameHint = Math.Max(128, frames.Max(frame => frame.Length));
                    var batch = new LabFrameBatch(output, frames, pooled: buffered is not null); output = null; return batch;
                }
                if (buffered is not null) ArrayPool<byte>.Shared.Return(output, clearArray: true);
                output = null;
            }
        }
        finally { if (output is not null && buffered is not null) ArrayPool<byte>.Shared.Return(output, clearArray: true); Leave(tx: true); }
    }

    private static async Task WaitForEventAsync(WaitHandle handle, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (handle.WaitOne(0)) { token.ThrowIfCancellationRequested(); return; }
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var registration = ThreadPool.RegisterWaitForSingleObject(handle, static (state, _) => ((TaskCompletionSource)state!).TrySetResult(), completion, Timeout.Infinite, true);
        using var cancellation = token.Register(static state => ((TaskCompletionSource)state!).TrySetCanceled(), completion);
        try { await completion.Task.ConfigureAwait(false); }
        finally { registration.Unregister(null); }
    }

    public async ValueTask WriteBatchAsync(IReadOnlyList<ReadOnlyMemory<byte>> frames, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(frames);
        if (frames.Count is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(frames));
        if (notification is null)
        {
            foreach (var frame in frames) if (!DriverProtocolLab.IsUntaggedAccessFrame(frame.Span)) throw new InvalidDataException("Trame RX access invalide");
            foreach (var frame in frames) await WriteAsync(frame, token).ConfigureAwait(false);
            return;
        }
        Enter(tx: false, token);
        byte[]? request = null;
        var buffered = io as IDriverControlBufferIoLab;
        try
        {
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token, stop.Token);
            var requestLength = DriverDataV2Lab.RequestLength(2, instanceId, organizationTag, generation, (uint)frames.Count, frames: frames);
            request = buffered is null ? new byte[requestLength] : ArrayPool<byte>.Shared.Rent(requestLength);
            DriverDataV2Lab.EncodeRequest(request.AsSpan(0, requestLength), 2, instanceId, organizationTag, generation, (uint)frames.Count, frames: frames);
            var reply = new byte[16];
            var started = Stopwatch.GetTimestamp();
            while (true)
            {
                linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                try
                {
                    Volatile.Write(ref rxIoStarted, Stopwatch.GetTimestamp());
                    uint written;
                    try { written = buffered is null ? io.Call(DriverDataV2Lab.RxCode, request, reply) : buffered.CallBuffered(DriverDataV2Lab.RxCode, request, requestLength, reply, reply.Length); }
                    finally { Volatile.Write(ref rxIoStarted, 0); }
                    linked.Token.ThrowIfCancellationRequested(); ThrowIfClosed();
                    _ = DriverDataV2Lab.ParseReply(reply, written, 2, frames.Count);
                    return;
                }
                catch (IOException ex) when (ex.InnerException is Win32Exception w && w.NativeErrorCode is 21 or 170 && Stopwatch.GetElapsedTime(started) < TimeSpan.FromSeconds(2))
                {
                    var remaining = TimeSpan.FromSeconds(2) - Stopwatch.GetElapsedTime(started);
                    if (remaining <= TimeSpan.Zero) throw;
                    await Task.Delay(remaining < SaturationDelay ? remaining : SaturationDelay, linked.Token).ConfigureAwait(false);
                    if (Stopwatch.GetElapsedTime(started) >= TimeSpan.FromSeconds(2)) throw;
                }
            }
        }
        finally { if (request is not null && buffered is not null) ArrayPool<byte>.Shared.Return(request, clearArray: true); Leave(tx: false); }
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
        notification?.Dispose();
        stop.Dispose();
        if (failure is null) completion.TrySetResult(); else completion.TrySetException(failure);
    }
}
