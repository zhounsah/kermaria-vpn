namespace Kermaria.L3Active.Client;

// The window uses the same read-only refresh on initial load and on timer ticks.
// Dependencies are injected so the startup sequence can be exercised without Windows services.
internal static class StartupRefresh
{
    internal static async Task<Response> Read(
        Func<Task<Response>> clientInfo,
        Func<Task> heartbeat,
        bool heartbeatDue,
        Func<Exception, bool> isServiceError)
    {
        var response = await clientInfo();
        if (heartbeatDue)
        {
            try { await heartbeat(); }
            catch (Exception error) when (isServiceError(error)) { }
        }
        return response;
    }
}
