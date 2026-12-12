using System.Security.Authentication;
using Kermaria.Agent;

internal static class PasswordReconnectTraceTests
{
#if PASSWORD_RECONNECT_STANDALONE
    private static async Task Main(string[] args)
    {
        if (args is ["--tap-profile-revision"]) { await TapProfileRevisionTests.Run(); return; }
        await TapProfileRevisionTests.Run(); await Run(); await PasswordReconnectTests.Run(); await PasswordReconnectBridgeTests.Run(); await PasswordReconnectRouteTests.Run(); await PasswordReconnectP1Tests.Run(); await PasswordReconnectTapReadinessTests.Run(); await DirectSessionStatusTests.RunAsync(); await TapWindows6QuicBridgeLabTests.RunAsync();
    }
#endif
    internal static async Task Run()
    {
        foreach (var error in new Exception[]
        {
            new IOException("fixture-password-in-exception"),
            new AuthenticationException("fixture-password-in-exception"),
            new System.ComponentModel.Win32Exception(5, "fixture-password-in-exception")
        })
        {
            var events = new System.Collections.Concurrent.ConcurrentQueue<string>();
            var controller = new L3ControllerLab((_, _) => Task.FromException(error), events.Enqueue);
            controller.Execute("Connect", true);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            while (controller.Status != L3ControlState.Faulted)
                await Task.Delay(10, timeout.Token);
            await controller.StopAsync();
            string[] entries = events.ToArray();
            if (!entries.Any(entry => entry.StartsWith("session_error:" + error.GetType().Name + ":", StringComparison.Ordinal)) ||
                entries.Any(entry => entry.Contains("fixture-password-in-exception", StringComparison.Ordinal)))
                throw new InvalidOperationException("Session audit must retain the error type but exclude exception messages");
            if (error is System.ComponentModel.Win32Exception && !entries.Any(entry => entry.Contains("win32=5", StringComparison.Ordinal)))
                throw new InvalidOperationException("Win32 error code was lost");
        }
        Console.WriteLine("PASS session audit excludes exception messages and retains typed error codes");
        if (ActiveConnectionPolicy.Retryable(new AuthenticationException()) ||
            ActiveConnectionPolicy.Retryable(new UnauthorizedAccessException()) ||
            ActiveConnectionPolicy.Retryable(new InvalidDataException()) ||
            !ActiveConnectionPolicy.Retryable(new IOException()))
            throw new InvalidOperationException("A security refusal became retryable or a network failure did not");
        byte[] username = [1, 2, 3], password = [4, 5, 6];
        using (var credential = new DirectoryCredential(username, password)) { }
        if (username.Any(value => value != 0) || password.Any(value => value != 0))
            throw new InvalidOperationException("Per-attempt credential buffers were not erased");
        Console.WriteLine("PASS retry classification fails closed on security refusals; attempt credentials are erased");
    }
}
