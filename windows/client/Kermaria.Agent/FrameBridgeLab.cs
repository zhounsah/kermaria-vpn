using System.IO;
namespace Kermaria.Agent;

// LAB_ONLY model: binding values must come from separately verified provisioning
// and transport admission. Equality here is not authentication or authorization.
public sealed record FrameBridgeBinding(string Instance, string Organization, string Hub, string Session, ulong Generation)
{
    internal bool Valid => ValidId(Instance) && ValidId(Organization) && ValidId(Hub) && ValidId(Session) && Generation != 0;
    private static bool ValidId(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 128;
}

// Implementations must own their returned arrays, honor cancellation, and never
// return a partial frame. A null read signals a closed endpoint. WriteAsync must
// finish using its buffer before returning.
public interface ILabFrameEndpoint
{
    FrameBridgeBinding Binding { get; }
    ValueTask<byte[]?> ReadAsync(CancellationToken cancellationToken);
    ValueTask WriteAsync(ReadOnlyMemory<byte> frame, CancellationToken cancellationToken);
}

public static class FrameBridgeLab
{
    // One in-flight frame per direction; there is no intermediate unbounded queue.
    // The caller owns endpoints and must close/drain them after this task returns.
    public static async Task RunAsync(FrameBridgeBinding expected, ILabFrameEndpoint adapter, ILabFrameEndpoint transport, CancellationToken cancellationToken)
        => await RunAsync(expected, adapter, transport, cancellationToken, null, null).ConfigureAwait(false);

    internal static async Task RunAsync(FrameBridgeBinding expected, ILabFrameEndpoint adapter, ILabFrameEndpoint transport,
        CancellationToken cancellationToken, Action? onDirectionStopped, Action<string>? observe)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(transport);
        if (!expected.Valid || adapter.Binding != expected || transport.Binding != expected)
            throw new InvalidOperationException("LAB_ONLY binding mismatch");
        cancellationToken.ThrowIfCancellationRequested();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var outgoing = PumpAsync(adapter, transport, stop.Token, observe, "tx_pull", "quic_write");
        var incoming = PumpAsync(transport, adapter, stop.Token, observe, "quic_read", "rx_push");
        try
        {
            var first = await Task.WhenAny(outgoing, incoming).ConfigureAwait(false);
            onDirectionStopped?.Invoke();
            await first.ConfigureAwait(false);
        }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(outgoing, incoming).ConfigureAwait(false); }
            catch { /* first failure or cancellation is propagated by the outer await */ }
        }
    }

    private static async Task PumpAsync(ILabFrameEndpoint source, ILabFrameEndpoint destination, CancellationToken cancellationToken,
        Action<string>? observe, string readEvent, string writeEvent)
    {
        await Task.Yield(); // start both directions even with synchronously completing endpoints
        while (true)
        {
            var frame = await source.ReadAsync(cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (frame is null) throw new IOException("LAB_ONLY endpoint closed");
            if (!DriverProtocolLab.IsUntaggedAccessFrame(frame))
                throw new InvalidDataException("LAB_ONLY invalid frame length");
            observe?.Invoke(readEvent);
            await destination.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            observe?.Invoke(writeEvent);
        }
    }
}


