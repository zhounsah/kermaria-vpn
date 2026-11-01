using System.IO;

namespace Kermaria.Agent;

// LAB_ONLY candidate for the synchronous, non-pending data IOCTL contract.
// The kernel currently denies both codes. The caller keeps the bound control
// handle alive until the two frame pumps have drained.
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
    private int closed;
    public FrameBridgeBinding Binding { get; }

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
        await Task.Yield();
        var output = new byte[DriverProtocolLab.MaximumAccessFrame];
        while (true)
        {
            ThrowIfClosed(); token.ThrowIfCancellationRequested();
            // Synchronous DeviceIoControl cannot be interrupted mid-call.
            var written = io.Call(TxPullCode, txRequest, output);
            if (written == 0)
            {
                await Task.Delay(EmptyDelay, token).ConfigureAwait(false);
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

    public ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken token)
    {
        ThrowIfClosed(); token.ThrowIfCancellationRequested();
        if (!DriverProtocolLab.IsUntaggedAccessFrame(frame.Span))
            throw new InvalidDataException("Taille RX pilote invalide");
        var request = DriverProtocolLab.RxPush(instanceId, organizationTag, generation, frame.Span);
        _ = io.Call(RxPushCode, request, null);
        return ValueTask.CompletedTask;
    }

    private void ThrowIfClosed()
    { if (Volatile.Read(ref closed) != 0) throw new ObjectDisposedException(nameof(DriverFrameEndpointLab)); }
    // The owning session closes the control handle only after its pump drains.
    public ValueTask DisposeAsync() { Interlocked.Exchange(ref closed, 1); return ValueTask.CompletedTask; }
}
