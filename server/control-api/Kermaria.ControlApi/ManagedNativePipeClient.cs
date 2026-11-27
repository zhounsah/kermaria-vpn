using System.Buffers.Binary;
using System.IO.Pipes;
using Kermaria.NetworkAccess;

internal sealed class ManagedNativePipeClient(string name,
    Func<Microsoft.Win32.SafeHandles.SafePipeHandle, bool>? authorizeConnection = null)
{
    internal async Task<NativeBackendReply> Call(NativeBackendRequest request, CancellationToken stop,
        Func<Microsoft.Win32.SafeHandles.SafePipeHandle, bool>? authorizeServer = null)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop); deadline.CancelAfter(TimeSpan.FromSeconds(20));
        using var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous,
            System.Security.Principal.TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(deadline.Token);
        if (authorizeConnection is not null && !authorizeConnection(pipe.SafePipeHandle) ||
            authorizeServer is not null && !authorizeServer(pipe.SafePipeHandle))
            throw new UnauthorizedAccessException("Identité du service natif refusée.");
        byte[] body = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(request, ManagedNativeContract.Json);
        if (body.Length > 131072) throw new InvalidDataException("Commande native trop grande");
        byte[] header = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(header, checked((uint)body.Length));
        await pipe.WriteAsync(header, deadline.Token); await pipe.WriteAsync(body, deadline.Token); await pipe.FlushAsync(deadline.Token);
        await pipe.ReadExactlyAsync(header, deadline.Token);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length is 0 or > 131072) throw new InvalidDataException("Reponse native trop grande");
        byte[] reply = new byte[length];
        try { await pipe.ReadExactlyAsync(reply, deadline.Token); return ManagedNativeContract.Read<NativeBackendReply>(reply); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(reply); }
    }
}
