using System.Text.Json;

namespace Kermaria.ServerProduction;

internal static class ChildProtocol
{
    internal static bool Ready(ReadOnlySpan<byte> line)
    {
        if (line.Length > 8192) throw new InvalidDataException("Engine startup line too long");
        try
        {
            using var doc = JsonDocument.Parse(line.ToArray());
            if (doc.RootElement.ValueKind != JsonValueKind.Object ||
                doc.RootElement.EnumerateObject().GroupBy(p => p.Name, StringComparer.Ordinal).Any(g => g.Count() != 1)) return false;
            return doc.RootElement.TryGetProperty("event", out var evt) && evt.GetString() == "ready" &&
                doc.RootElement.TryGetProperty("mode", out var mode) && mode.GetString() == "TLS_CNG_ACTIVE_CANDIDATE";
        }
        catch (JsonException) { return false; }
    }

    internal static async Task StopAsync(Stream input, Task<int> exit, Task drain, Action terminateJob,
        TimeSpan timeout, CancellationToken stop)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(stop); limit.CancelAfter(timeout);
        try
        {
            await input.WriteAsync(new byte[] { 1 }, limit.Token).AsTask().WaitAsync(limit.Token);
            await input.FlushAsync(limit.Token).WaitAsync(limit.Token);
            if (await exit.WaitAsync(limit.Token) != 0) throw new IOException("Engine stopped with failure");
            await drain.WaitAsync(limit.Token);
        }
        catch { terminateJob(); throw; }
    }
}
