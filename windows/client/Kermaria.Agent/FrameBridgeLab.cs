using System.IO;
namespace Kermaria.Agent;

// Drain all owned tasks and retain concurrent failures. Cancellation of a
// sibling task during draining is expected and is not itself a failure.
internal sealed class FrameBridgeFailures
{
    private readonly List<Exception> errors = [];
    internal void Add(Exception error)
    {
        if (!errors.Any(existing => ReferenceEquals(existing, error))) errors.Add(error);
    }
    internal async Task DrainAsync(params Task[] tasks)
    {
        try { await Task.WhenAll(tasks).ConfigureAwait(false); } catch { }
        foreach (var task in tasks)
            if (task.Exception is { } failure)
                foreach (var error in failure.InnerExceptions) Add(error);
    }
    internal void ThrowIfAny()
    {
        if (errors.Count == 1) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(errors[0]).Throw();
        if (errors.Count > 1) throw new AggregateException("Session failure or cleanup not confirmed", errors);
    }
}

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
        var failures = new FrameBridgeFailures();
        try
        {
            var first = await Task.WhenAny(outgoing, incoming).ConfigureAwait(false);
            onDirectionStopped?.Invoke();
            await first.ConfigureAwait(false);
        }
        catch (Exception error) { failures.Add(error); }
        finally
        {
            try { stop.Cancel(); } catch (Exception error) { failures.Add(error); }
            await failures.DrainAsync(outgoing, incoming).ConfigureAwait(false);
        }
        failures.ThrowIfAny();
    }

    private static async Task PumpAsync(ILabFrameEndpoint source, ILabFrameEndpoint destination, CancellationToken cancellationToken,
        Action<string>? observe, string readEvent, string writeEvent)
    {
        await Task.Yield(); // start both directions even with synchronously completing endpoints
        while (true)
        {
            if (source is ILabBatchFrameEndpoint batchSource && destination is ILabBatchFrameEndpoint batchDestination &&
                source is not DriverFrameEndpointLab { BatchEnabled: false } && destination is not DriverFrameEndpointLab { BatchEnabled: false })
            {
                int limit = Math.Min(source is DriverFrameEndpointLab from ? from.BatchFrameLimit : LabFrameBatch.MaximumFrames,
                    destination is DriverFrameEndpointLab to ? to.BatchFrameLimit : LabFrameBatch.MaximumFrames);
                using var batch = await batchSource.ReadBatchAsync(limit, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                if (source.Binding != destination.Binding) throw new InvalidOperationException("LAB_ONLY batch binding mismatch");
                foreach (var batchFrame in batch.Frames)
                {
                    if (!DriverProtocolLab.IsUntaggedAccessFrame(batchFrame.Span)) throw new InvalidDataException("LAB_ONLY invalid batch frame");
                    observe?.Invoke(readEvent);
                }
                await batchDestination.WriteBatchAsync(batch.Frames, cancellationToken).ConfigureAwait(false);
                foreach (var _ in batch.Frames) observe?.Invoke(writeEvent);
                continue;
            }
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


