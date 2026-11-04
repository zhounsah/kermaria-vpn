namespace Kermaria.Client.Telemetry;

// The MVP IPC has no counters. Null means unknown, never zero.
public sealed record TelemetrySnapshot(long? BytesSent, long? BytesReceived, TimeSpan? SessionDuration, double? LatencyMilliseconds)
{
    public static TelemetrySnapshot Unavailable { get; } = new(null, null, null, null);
    public string SentDisplay => FormatBytes(BytesSent);
    public string ReceivedDisplay => FormatBytes(BytesReceived);
    public string DurationDisplay => SessionDuration?.ToString(@"d\.hh\:mm\:ss") ?? "Non disponible";
    public string LatencyDisplay => LatencyMilliseconds is double value ? $"{value:0.##} ms" : "Non disponible";
    private static string FormatBytes(long? value) => value is long count ? $"{count:N0} octets" : "Non disponible";
}
