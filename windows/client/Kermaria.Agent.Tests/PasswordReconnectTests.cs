using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Kermaria.Agent;

internal static class PasswordReconnectTests
{
    internal static async Task Run()
    {
        var enabled = new ActiveConnectionPolicy("kermaria-service-runtime-v1", Reconnect: true, MaximumRetries: 2);
        if (!PasswordReconnectIntent.RetentionAllowed(true, enabled) || PasswordReconnectIntent.RetentionAllowed(false, enabled) ||
            PasswordReconnectIntent.RetentionAllowed(true, enabled with { Reconnect = false }) ||
            PasswordReconnectIntent.RetentionAllowed(true, enabled with { MaximumRetries = 0 }))
            throw new InvalidOperationException("Credential retention ignored the reconnect policy");
        byte[] plain = Encoding.UTF8.GetBytes("fixture-password-only");
        byte[] protectedBytes = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
        var intent = new PasswordReconnectIntent(new DirectoryCredentialInput("fixture", protectedBytes));
        CryptographicOperations.ZeroMemory(protectedBytes);
        var field = typeof(PasswordReconnectIntent).GetField("protectedPassword", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        byte[] stored = (byte[])field.GetValue(intent)!;
        int attempts = 0;
        var observations = new List<byte[]>();
        var controller = new L3ControllerLab((ready, token) =>
        {
            using var credential = intent.OpenAttempt(token);
            if (!credential.Password.SequenceEqual(plain)) throw new InvalidOperationException("Credential was not restored");
            observations.Add(credential.Password);
            attempts++;
            if (attempts == 1) return Task.FromException(new SocketException((int)SocketError.NetworkDown));
            ready(true);
            return Task.FromException(new AuthenticationException("fixture refusal"));
        }, _ => { });
        async Task AwaitFault()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (controller.Status != L3ControlState.Faulted) await Task.Delay(10, timeout.Token);
        }
        controller.Execute("Connect", true); await AwaitFault();
        controller.Execute("Connect", true); await AwaitFault();
        await controller.StopAsync();
        if (attempts != 2 || observations.Any(buffer => buffer.Any(value => value != 0)) || ReferenceEquals(observations[0], observations[1]))
            throw new InvalidOperationException("Each attempt must have fresh, erased plaintext buffers");
        intent.Dispose();
        if (stored.Any(value => value != 0)) throw new InvalidOperationException("Protected credential was not erased");
        try { intent.OpenAttempt(CancellationToken.None); throw new InvalidOperationException("Disposed intent reopened"); }
        catch (ObjectDisposedException) { }
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        using var second = new PasswordReconnectIntent(new DirectoryCredentialInput("fixture", ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine)));
        try { second.OpenAttempt(cancelled.Token); throw new InvalidOperationException("Cancelled attempt opened"); }
        catch (OperationCanceledException) { }
        CryptographicOperations.ZeroMemory(plain);

        var network = new SocketException((int)SocketError.NetworkDown);
        if (PasswordReconnectIntent.IsTransient(network) || PasswordReconnectIntent.IsTransient(new IOException("transport", network)) ||
            !PasswordReconnectIntent.IsTransient(new ActiveConnectivityException("connect", network)) ||
            !PasswordReconnectIntent.IsTransient(new PasswordReconnectPhysicalNetworkLostException()) ||
            !PasswordReconnectIntent.IsTransient(new ActiveConnectivityException("connect", new OperationCanceledException())) ||
            PasswordReconnectIntent.IsTransient(new AuthenticationException("refused", network)) ||
            PasswordReconnectIntent.IsTransient(new IOException("unknown")) || PasswordReconnectIntent.IsTransient(new EndOfStreamException()) ||
            PasswordReconnectIntent.IsTransient(new AggregateException(network, new IOException("cleanup"))) ||
            PasswordReconnectIntent.IsTransient(new SocketException((int)SocketError.AccessDenied)))
            throw new InvalidOperationException("Transient error classification is not fail-closed");
        Console.WriteLine("PASS DPAPI intent, fresh attempt buffers, disposal, cancellation and fail-closed retry classification");
    }
}
