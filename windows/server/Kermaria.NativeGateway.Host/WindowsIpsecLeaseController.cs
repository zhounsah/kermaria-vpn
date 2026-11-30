using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record WindowsIpsecProfile(
    string ServerEndpoint, string PeerEndpoint, string ClientAddress,
    string ServerIdentity, string PeerIdentity, string ServerCertificateHex, string PeerCertificateHex,
    string ServerCertificateSha256, string PeerCertificateSha256, string[] ProtectedPrefixes);

internal sealed record WindowsIpsecToolRequest(
    string Operation, string Protocol,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? LeaseId,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    WindowsIpsecProfile? Profile,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    ulong? Generation = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    uint? DurationMs = null);

internal sealed record WindowsIpsecToolReply(string State, ulong? IkeId = null, uint? RequestId = null,
    uint? InboundSpi = null, uint? OutboundSpi = null, ulong? Generation = null);

/// <summary>Direct, bounded Windows service control of the signed native VICI helper.</summary>
internal sealed class WindowsIpsecLeaseController
{
    internal static readonly TimeSpan InvocationTimeout = TimeSpan.FromSeconds(8);
    private const int MaximumRequest = 128 * 1024;
    private const int MaximumReply = 16 * 1024;
    private readonly string executable;
    private readonly string socket;
    private readonly byte[] expectedHash;

    internal WindowsIpsecLeaseController(string executable, string sha256, string socket)
    {
        if (!ManagedNativeContract.Hash(sha256) ||
            !Path.IsPathFullyQualified(executable) ||
            !Path.IsPathFullyQualified(socket) ||
            executable.StartsWith(@"\\", StringComparison.Ordinal) ||
            socket.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("Native local IPsec paths or binary hash refused.");
        this.executable = Path.GetFullPath(executable);
        this.socket = Path.GetFullPath(socket);
        expectedHash = Convert.FromHexString(sha256);
    }

    internal void EnsureReady()
    {
        using var image = OpenVerifiedImage();
    }

    private FileStream OpenVerifiedImage()
    {
        HostStateSecurity.PrivatePath(executable, false);
        HostStateSecurity.PrivatePath(Path.GetDirectoryName(socket)!, true);
        var image = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(image), expectedHash))
                throw new UnauthorizedAccessException("Native IPsec helper binary changed.");
            return image;
        }
        catch { image.Dispose(); throw; }
    }

    internal Task StageAsync(Guid leaseId, string protocol, WindowsIpsecProfile profile, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return InvokeAsync(CreateRequest("stage", leaseId, protocol, profile), token);
    }

    internal async Task<WindowsIpsecToolReply?> ObserveAsync(Guid leaseId, string protocol, WindowsIpsecProfile profile,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var reply = await InvokeAsync(CreateRequest("observe", leaseId, protocol, profile), token).ConfigureAwait(false);
        return reply.State == "waiting" ? null : reply;
    }

    internal Task CloseAsync(Guid leaseId, string protocol, CancellationToken token) =>
        InvokeAsync(CreateRequest("close", leaseId, protocol, null), token);

    internal Task ArmAsync(Guid leaseId, WindowsIpsecProfile profile, ulong generation, uint durationMs,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(profile);
        return InvokeAsync(CreateRequest("arm", leaseId, "ikev2", profile, generation, durationMs), token);
    }

    internal Task DisarmAsync(ulong generation, CancellationToken token) =>
        InvokeAsync(CreateRequest("disarm", null, "ikev2", null, generation), token);

    internal static WindowsIpsecToolRequest CreateRequest(string operation, Guid? leaseId, string protocol,
        WindowsIpsecProfile? profile, ulong? generation = null, uint? durationMs = null)
    {
        bool valid = operation switch
        {
            "stage" or "observe" => leaseId is not null && leaseId != Guid.Empty &&
                protocol is "ikev2" or "l2tp_ipsec" && profile is not null && generation is null && durationMs is null,
            "close" => leaseId is not null && leaseId != Guid.Empty &&
                protocol is "ikev2" or "l2tp_ipsec" && profile is null && generation is null && durationMs is null,
            "arm" => leaseId is not null && leaseId != Guid.Empty && protocol == "ikev2" &&
                profile is not null && generation is > 0 && durationMs is >= 1 and <= 120_000,
            "disarm" => leaseId is null && protocol == "ikev2" && profile is null &&
                generation is > 0 && durationMs is null,
            _ => false
        };
        if (!valid) throw new InvalidDataException("Native IPsec lease operation parameters refused.");
        return new(operation, protocol, leaseId?.ToString("N"), profile, generation, durationMs);
    }

    private async Task<WindowsIpsecToolReply> InvokeAsync(WindowsIpsecToolRequest request, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(InvocationTimeout);
        var stop = deadline.Token;
        stop.ThrowIfCancellationRequested();
        using var image = OpenVerifiedImage();

        var payload = JsonSerializer.SerializeToUtf8Bytes(
            request, ManagedNativeContract.Json);
        if (payload.Length > MaximumRequest) throw new InvalidDataException("Native IPsec request is too large.");
        var start = new ProcessStartInfo(executable)
        {
            WorkingDirectory = Path.GetDirectoryName(executable)!,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("vici-managed-lease");
        start.ArgumentList.Add("unix://" + socket.Replace('\\', '/'));
        stop.ThrowIfCancellationRequested();
        using var process = Process.Start(start) ?? throw new IOException("Native IPsec helper cannot start.");
        try
        {
            var response = ReadReplyAsync(process.StandardOutput.BaseStream, stop);
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, stop);
            await process.StandardInput.BaseStream.WriteAsync(payload, stop).ConfigureAwait(false);
            process.StandardInput.Close();
            var output = await response.ConfigureAwait(false);
            await Task.WhenAll(errors, process.WaitForExitAsync(stop)).ConfigureAwait(false);
            stop.ThrowIfCancellationRequested();
            if (process.ExitCode != 0)
                throw new IOException("The Windows IPsec lease operation was not confirmed.");
            return ParseReply(request.Operation, request.Protocol, request.Generation, output);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().ConfigureAwait(false);
            }
        }
    }

    internal static WindowsIpsecToolReply ParseReply(string operation, string protocol, ulong? generation, byte[] output)
    {
        var reply = ManagedNativeContract.Read<WindowsIpsecToolReply>(output);
        if (operation is "arm" or "disarm")
        {
            using var document = JsonDocument.Parse(output);
            var properties = document.RootElement.EnumerateObject().Select(property => property.Name).ToArray();
            if (properties.Length != 2 || !properties.Contains("state") || !properties.Contains("generation"))
                throw new InvalidDataException("Windows IPsec generation acknowledgement contains unexpected fields.");
        }
        ValidateReply(operation, protocol, reply, generation);
        return reply;
    }

    internal static void ValidateReply(string operation, string protocol, WindowsIpsecToolReply reply, ulong? generation = null)
    {
        bool emptyProof = reply.IkeId is null && reply.RequestId is null && reply.InboundSpi is null && reply.OutboundSpi is null;
        bool valid = operation switch
        {
            "stage" => reply.State == "staged" && emptyProof && reply.Generation is null && generation is null,
            "close" => reply.State == "closed" && emptyProof && reply.Generation is null && generation is null,
            "observe" when reply.State == "waiting" => emptyProof && reply.Generation is null && generation is null,
            "observe" when reply.State == "established" => protocol is "ikev2" or "l2tp_ipsec" &&
                reply.IkeId is > 0 && reply.RequestId is > 0 && reply.InboundSpi is > 0 && reply.OutboundSpi is > 0 &&
                reply.Generation is null && generation is null,
            "arm" or "disarm" => protocol == "ikev2" && emptyProof && generation is > 0 &&
                reply.Generation == generation && reply.State == (operation == "arm" ? "armed" : "disarmed"),
            _ => false
        };
        if (!valid) throw new InvalidDataException("Windows IPsec reply did not confirm the requested operation.");
    }

    private static async Task<byte[]> ReadReplyAsync(Stream stream, CancellationToken token)
    {
        using var result = new MemoryStream();
        var buffer = new byte[4096];
        int count;
        while ((count = await stream.ReadAsync(buffer, token).ConfigureAwait(false)) != 0)
        {
            if (result.Length + count > MaximumReply) throw new InvalidDataException("Native IPsec reply is too large.");
            result.Write(buffer, 0, count);
        }
        return result.ToArray();
    }
}
