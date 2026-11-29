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
    string Operation, string Protocol, string LeaseId,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    WindowsIpsecProfile? Profile);

internal sealed record WindowsIpsecToolReply(string State, ulong? IkeId = null, uint? RequestId = null,
    uint? InboundSpi = null, uint? OutboundSpi = null);

/// <summary>Direct, bounded Windows service control of the signed native VICI helper.</summary>
internal sealed class WindowsIpsecLeaseController
{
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
        return InvokeAsync("stage", leaseId, protocol, profile, token);
    }

    internal async Task<WindowsIpsecToolReply?> ObserveAsync(Guid leaseId, string protocol, WindowsIpsecProfile profile,
        CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(profile);
        var reply = await InvokeAsync("observe", leaseId, protocol, profile, token).ConfigureAwait(false);
        return reply.State == "waiting" ? null : reply;
    }

    internal Task CloseAsync(Guid leaseId, string protocol, CancellationToken token) =>
        InvokeAsync("close", leaseId, protocol, null, token);

    private async Task<WindowsIpsecToolReply> InvokeAsync(string operation, Guid leaseId, string protocol,
        WindowsIpsecProfile? profile, CancellationToken token)
    {
        if (leaseId == Guid.Empty || protocol is not ("ikev2" or "l2tp_ipsec"))
            throw new InvalidDataException("Native IPsec lease identity refused.");
        token.ThrowIfCancellationRequested();
        using var image = OpenVerifiedImage();

        var payload = JsonSerializer.SerializeToUtf8Bytes(
            new WindowsIpsecToolRequest(operation, protocol, leaseId.ToString("N"), profile), ManagedNativeContract.Json);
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
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        var stop = deadline.Token;
        using var process = Process.Start(start) ?? throw new IOException("Native IPsec helper cannot start.");
        try
        {
            var response = ReadReplyAsync(process.StandardOutput.BaseStream, stop);
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, stop);
            await process.StandardInput.BaseStream.WriteAsync(payload, stop).ConfigureAwait(false);
            process.StandardInput.Close();
            var output = await response.ConfigureAwait(false);
            await Task.WhenAll(errors, process.WaitForExitAsync(stop)).ConfigureAwait(false);
            if (process.ExitCode != 0)
                throw new IOException("The Windows IPsec lease operation was not confirmed.");
            var reply = ManagedNativeContract.Read<WindowsIpsecToolReply>(output);
            ValidateReply(operation, protocol, reply);
            return reply;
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

    internal static void ValidateReply(string operation, string protocol, WindowsIpsecToolReply reply)
    {
        bool emptyProof = reply.IkeId is null && reply.RequestId is null && reply.InboundSpi is null && reply.OutboundSpi is null;
        bool valid = operation switch
        {
            "stage" => reply.State == "staged" && emptyProof,
            "close" => reply.State == "closed" && emptyProof,
            "observe" when reply.State == "waiting" => emptyProof,
            "observe" when reply.State == "established" => protocol is "ikev2" or "l2tp_ipsec" &&
                reply.IkeId is > 0 && reply.RequestId is > 0 && reply.InboundSpi is > 0 && reply.OutboundSpi is > 0,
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
