using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Kermaria.Configuration;
using Kermaria.TcpIngress;

/// <summary>
/// Read-only peer liveness over the existing mutually authenticated, pinned role transport.
/// A successful echo is not a role assertion, lease, authorization, or health guarantee.
/// The caller owns scheduling and must supply the configured topology and pinned client.
/// </summary>
internal static class HaPeerHeartbeat
{
    private static ReadOnlySpan<byte> Marker => "KPHBEA1!"u8;
    private const int MaxJsonBytes = 1024;
    private const string MessageType = "heartbeat";
    private static readonly JsonSerializerOptions Wire = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict,
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    private sealed record Message(string Type, string Cluster, ulong Generation,
        string Source, string Destination, string Nonce);

    internal static Func<byte[], CancellationToken, Task<byte[]?>> Wrap(
        HaRoleTopology topology, Func<byte[], CancellationToken, Task<byte[]?>> next)
    {
        ArgumentNullException.ThrowIfNull(topology);
        ArgumentNullException.ThrowIfNull(next);
        return (frame, stop) =>
        {
            if (!frame.AsSpan().StartsWith(Marker)) return next(frame, stop);
            stop.ThrowIfCancellationRequested();
            return Task.FromResult(Respond(topology, frame));
        };
    }

    // These helpers let the owning integration exercise the wire contract without a listener.
    internal static byte[]? CreateRequest(HaRoleTopology topology)
    {
        ArgumentNullException.ThrowIfNull(topology);
        if (!ValidTopology(topology)) return null;
        return Encode(new Message(MessageType, topology.ClusterId, topology.Generation,
            topology.LocalNode, topology.PeerNode, Convert.ToHexString(RandomNumberGenerator.GetBytes(32))));
    }

    internal static byte[]? Respond(HaRoleTopology topology, byte[] frame)
    {
        ArgumentNullException.ThrowIfNull(topology);
        ArgumentNullException.ThrowIfNull(frame);
        if (!ValidTopology(topology) || !TryDecode(frame, out var message) ||
            message!.Cluster != topology.ClusterId || message.Generation != topology.Generation ||
            message.Source != topology.PeerNode || message.Destination != topology.LocalNode)
            return null;
        return Encode(message);
    }

    internal static async Task<bool> ProbeAsync(HaRoleTopology topology, RemoteRoleEvidenceClient peer,
        TimeSpan timeout, CancellationToken stop)
    {
        ArgumentNullException.ThrowIfNull(topology);
        ArgumentNullException.ThrowIfNull(peer);
        stop.ThrowIfCancellationRequested();
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromSeconds(10)) return false;
        byte[]? request = CreateRequest(topology);
        if (request is null || !TryDecode(request, out var expected)) return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(timeout);
        try
        {
            byte[]? reply = await peer.QueryAsync(request, Marker.Length + MaxJsonBytes, deadline.Token);
            stop.ThrowIfCancellationRequested();
            return !deadline.IsCancellationRequested && reply is not null &&
                TryDecode(reply, out var actual) && actual == expected;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch (Exception error) when (error is OperationCanceledException or IOException or SocketException or
            AuthenticationException or CryptographicException or TimeoutException or ObjectDisposedException)
        {
            stop.ThrowIfCancellationRequested();
            return false;
        }
    }

    private static bool ValidTopology(HaRoleTopology topology) =>
        ValidIdentifier(topology.ClusterId) && topology.Generation != 0 &&
        ValidIdentifier(topology.LocalNode) && ValidIdentifier(topology.PeerNode) &&
        !string.Equals(topology.LocalNode, topology.PeerNode, StringComparison.OrdinalIgnoreCase);

    private static bool ValidIdentifier(string? value) =>
        value is { Length: > 0 and <= 64 } && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    private static byte[]? Encode(Message message)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(message, Wire);
        if (json.Length > MaxJsonBytes) return null;
        byte[] frame = new byte[Marker.Length + json.Length];
        Marker.CopyTo(frame);
        json.CopyTo(frame.AsSpan(Marker.Length));
        return frame;
    }

    private static bool TryDecode(byte[] frame, out Message? message)
    {
        message = null;
        if (frame.Length <= Marker.Length || frame.Length > Marker.Length + MaxJsonBytes ||
            !frame.AsSpan().StartsWith(Marker)) return false;
        try
        {
            message = JsonSerializer.Deserialize<Message>(frame.AsSpan(Marker.Length), Wire);
            return message is not null && message.Type == MessageType && ValidIdentifier(message.Cluster) &&
                message.Generation != 0 && ValidIdentifier(message.Source) && ValidIdentifier(message.Destination) &&
                message.Nonce is { Length: 64 } && message.Nonce.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
        }
        catch (JsonException) { return false; }
    }
}
