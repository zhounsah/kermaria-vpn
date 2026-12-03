using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using Kermaria.Agent;

internal static class PasswordReconnectRouteTests
{
    internal static async Task Run()
    {
        foreach (var code in new[] { SocketError.NetworkDown, SocketError.NetworkUnreachable, SocketError.HostDown, SocketError.HostUnreachable })
        {
            try { PasswordReconnectIntent.ResolvePhysical(() => throw new SocketException((int)code)); throw new Exception("route unexpectedly accepted"); }
            catch (PasswordReconnectPhysicalRouteUnavailableException error) when (PasswordReconnectIntent.IsTransient(error)) { }
        }
        foreach (Exception refusal in new Exception[] { new SocketException((int)SocketError.AccessDenied),
            new InvalidDataException("profile"), new AuthenticationException("TLS"), new IOException("unknown") })
        {
            try { PasswordReconnectIntent.ResolvePhysical(() => throw refusal); throw new Exception("expected refusal"); }
            catch (Exception error) when (ReferenceEquals(error, refusal) && !PasswordReconnectIntent.IsTransient(error)) { }
        }

        byte[] secret = [1, 2, 3, 4];
        byte[] encrypted = ProtectedData.Protect(secret, null, DataProtectionScope.LocalMachine);
        using var intent = new PasswordReconnectIntent(new DirectoryCredentialInput("fixture", encrypted));
        CryptographicOperations.ZeroMemory(encrypted);
        int attempts = 0, admissions = 0;
        Exception? outcome = null;
        var established = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var controller = new L3ControllerLab(async (ready, stop) =>
        {
            using var credential = intent.OpenAttempt(stop);
            if (!credential.Password.SequenceEqual(secret)) throw new InvalidOperationException("attempt credentials missing");
            try
            {
                attempts++;
                if (attempts == 1) throw new PasswordReconnectPhysicalNetworkLostException();
                var address = PasswordReconnectIntent.ResolvePhysical(() => attempts == 2
                    ? throw new SocketException((int)SocketError.NetworkUnreachable) : IPAddress.Parse("192.0.2.10"));
                if (!address.Equals(IPAddress.Parse("192.0.2.10"))) throw new InvalidOperationException("wrong binding");
                admissions++; // Simulated fresh TLS and admission after route recovery.
                ready(true); established.TrySetResult();
                await Task.Delay(Timeout.Infinite, stop);
            }
            catch (Exception error) { outcome = error; throw; }
        }, _ => { });
        async Task AwaitFault()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (controller.Status != L3ControlState.Faulted) await Task.Delay(10, deadline.Token);
        }
        controller.Execute("Connect", true); await AwaitFault();
        if (outcome is null || !PasswordReconnectIntent.IsTransient(outcome)) throw new InvalidOperationException("loss not retryable");
        controller.Execute("Connect", true); await AwaitFault();
        if (outcome is not PasswordReconnectPhysicalRouteUnavailableException || !PasswordReconnectIntent.IsTransient(outcome))
            throw new InvalidOperationException("network outage stopped the reconnect");
        controller.Execute("Connect", true);
        await established.Task.WaitAsync(TimeSpan.FromSeconds(10));
        if (controller.Status != L3ControlState.Connected || admissions != 1 || attempts != 3)
            throw new InvalidOperationException("fresh admission after route recovery was not observed");
        controller.Execute("Disconnect", true);
        await controller.StopAsync();
        CryptographicOperations.ZeroMemory(secret);
        Console.WriteLine("PASS simulated physical loss, retry during outage, route recovery and fresh admission");
    }
}
