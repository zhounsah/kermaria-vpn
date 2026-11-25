using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Configuration;

public sealed record IngressRuntimeBackend(string BackendId, bool Ready, int ActiveRelays, long? ObservationAgeMs);

public sealed record IngressRuntimeStatus(
    [property: JsonPropertyName("schema")] string SchemaVersion,
    string ConfigSha256, DateTimeOffset ObservedAtUtc, bool ListenerBound, bool SelectionReady,
    string? PreferredBackendId, ulong? PreferenceRevision, IngressRuntimeBackend[] Backends);

/// <summary>The local, read-only ingress observation exchange.</summary>
public static class IngressRuntimeProtocol
{
    public const string Schema = "kermaria-ingress-runtime-v1";
    private const int MaxFrameBytes = 16384;
    private const int MaxRelayCount = 10_000;
    private static readonly TimeSpan MaxObservationAge = TimeSpan.FromSeconds(5);
    private static readonly byte[] Request = "KVPIRUN1"u8.ToArray();
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 4
    };

    public static string PipeName(string configSha256, int processId)
    {
        if (processId <= 0) throw new ArgumentOutOfRangeException(nameof(processId));
        string digest = NormalizeDigest(configSha256);
        return FormattableString.Invariant($"KermariaVpnIngressRuntime-{processId}-{digest}");
    }

    public static async Task WriteRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(Request, cancellationToken).ConfigureAwait(false);
    }

    public static async Task ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        var bytes = new byte[Request.Length];
        await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        if (!bytes.AsSpan().SequenceEqual(Request))
            throw new InvalidDataException("Unknown ingress observation request.");
    }

    public static async Task WriteFrameAsync(Stream stream, IngressRuntimeStatus? status, CancellationToken cancellationToken)
    {
        byte[] data = status is null ? [] : JsonSerializer.SerializeToUtf8Bytes(status, Json);
        if (data.Length > MaxFrameBytes) throw new InvalidDataException("Ingress observation exceeds the frame limit.");
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, data.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        if (data.Length != 0) await stream.WriteAsync(data, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<byte[]?> ReadFrameAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length is < 0 or > MaxFrameBytes) throw new InvalidDataException("Invalid ingress observation frame length.");
        if (length == 0) return null;
        var bytes = new byte[length];
        await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        return bytes;
    }

    public static IngressRuntimeStatus Parse(byte[] bytes, string configSha256, IReadOnlyCollection<string> backendIds, DateTimeOffset now)
    {
        if (bytes.Length is < 1 or > MaxFrameBytes) throw new InvalidDataException("Invalid ingress observation size.");
        string digest = NormalizeDigest(configSha256);
        var status = JsonSerializer.Deserialize<IngressRuntimeStatus>(bytes, Json)
            ?? throw new InvalidDataException("Ingress observation is missing.");
        if (status.SchemaVersion != Schema || status.ConfigSha256 != digest ||
            status.ObservedAtUtc.Offset != TimeSpan.Zero || status.ObservedAtUtc > now || now - status.ObservedAtUtc > MaxObservationAge ||
            status.Backends is not { Length: >= 1 and <= 32 } ||
            status.Backends.Any(backend => backend is null || !ValidId(backend.BackendId) ||
                backend.ActiveRelays is < 0 or > MaxRelayCount || backend.ObservationAgeMs is < 0 ||
                backend.Ready && backend.ObservationAgeMs is null) ||
            status.Backends.Sum(backend => backend.ActiveRelays) > MaxRelayCount ||
            !status.Backends.Select(backend => backend.BackendId).SequenceEqual(backendIds, StringComparer.Ordinal) ||
            backendIds.Distinct(StringComparer.Ordinal).Count() != backendIds.Count ||
            (status.PreferredBackendId is { } preferred && !backendIds.Contains(preferred, StringComparer.Ordinal)) ||
            status.PreferenceRevision == 0 || (status.PreferredBackendId is null && status.PreferenceRevision is not null) ||
            (status.SelectionReady && (!status.ListenerBound || status.PreferredBackendId is null || !status.Backends.Any(backend => backend.Ready))))
            throw new InvalidDataException("Ingress observation is stale, inconsistent or outside the registered scope.");
        return status;
    }

    private static bool ValidId(string? id) => id is { Length: > 0 and <= 128 } &&
        !string.IsNullOrWhiteSpace(id) && !id.Any(char.IsControl);

    private static string NormalizeDigest(string value)
    {
        if (value is not { Length: 64 } || !value.All(Uri.IsHexDigit))
            throw new InvalidDataException("Invalid relay configuration digest.");
        return value.ToLowerInvariant();
    }
}
