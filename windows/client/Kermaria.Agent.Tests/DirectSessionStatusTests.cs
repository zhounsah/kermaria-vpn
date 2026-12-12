using System.Security.Authentication;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal static class DirectSessionStatusTests
{
    internal static async Task RunAsync()
    {
        var unopened = new ActiveSessionStatus("direct-ethernet", VpnProtocols.Kermaria, "", "hub", "owner");
        try
        {
            unopened.Observe(new(VpnProtocols.Kermaria, "tls_tcp", "direct-ethernet", "", "hub",
                7, Guid.NewGuid().ToString(), "192.0.2.10", [], [], [], 60, 60, null,
                DateTimeOffset.UtcNow.AddMinutes(1), 2, "LAB_ONLY"));
            throw new Exception("Direct Ethernet evidence accepted before organization admission");
        }
        catch (AuthenticationException) { }
        ActiveSessionStatus? published = null;
        using var stop = new CancellationTokenSource();
        var denied = new AuthenticationException("fixture-secret-not-for-status");
        try
        {
            await L3ActiveControlPipe.RunDirectWithStatusAsync("hub", "S-1-5-21-1-2-3-1001",
                value => published = value, _ => Task.FromException(denied), stop.Token);
            throw new Exception("Authentication failure not propagated");
        }
        catch (AuthenticationException error) when (ReferenceEquals(error, denied)) { }
        var snapshot = published?.Read("Faulted") ?? throw new Exception("No status for failed direct admission");
        if (snapshot.DisconnectReason != "authentication_or_security_failure" || snapshot.Observation is not null ||
            snapshot.SubjectSid != "S-1-5-21-1-2-3-1001" || snapshot.RequestedProtocol != VpnProtocols.Kermaria ||
            System.Text.Json.JsonSerializer.Serialize(snapshot).Contains("fixture-secret-not-for-status"))
            throw new Exception("Incorrect or unsafe status for failed direct admission");
        ActiveSessionStatus? deniedAccess = null;
        try
        {
            await L3ActiveControlPipe.RunDirectWithStatusAsync("hub", "owner", value => deniedAccess = value,
                _ => Task.FromException(new UnauthorizedAccessException("private-detail")), CancellationToken.None);
            throw new Exception("Access failure not propagated");
        }
        catch (UnauthorizedAccessException) { }
        var deniedSnapshot = deniedAccess!.Read("Faulted");
        if (deniedSnapshot.DisconnectReason != "access_denied" ||
            System.Text.Json.JsonSerializer.Serialize(deniedSnapshot).Contains("private-detail"))
            throw new Exception("Access failure classification or redaction incorrect");

        ActiveSessionStatus? cancelled = null;
        stop.Cancel();
        try
        {
            await L3ActiveControlPipe.RunDirectWithStatusAsync("hub", null, value => cancelled = value,
                _ => Task.FromCanceled(stop.Token), stop.Token);
            throw new Exception("Cancellation not propagated");
        }
        catch (OperationCanceledException) { }
        if (cancelled?.Read("Idle").DisconnectReason != "cancelled") throw new Exception("Cancellation misreported");
        ActiveSessionStatus? active = null;
        var running = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var admitted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var success = L3ActiveControlPipe.RunDirectWithStatusAsync("hub", "owner", value => active = value,
            async status => { status.BindDirectOrganization("org"); admitted.SetResult(); await running.Task; }, CancellationToken.None);
        await admitted.Task;
        var during = active?.Read("Connected") ?? throw new Exception("Status absent after admission");
        if (during.State != "Unverified" || during.Observation is not null || during.DisconnectReason is not null)
            throw new Exception("Admission alone was reported as tunnel evidence");
        try { active!.BindDirectOrganization("other"); throw new Exception("Organization rebound"); }
        catch (InvalidOperationException) { }
        running.SetResult();
        await success;
        if (active!.Read("Faulted").AttemptId != during.AttemptId || active.Read("Faulted").DisconnectReason != "session_ended")
            throw new Exception("Attempt identity or final state changed unexpectedly");
        Console.WriteLine("PASS: direct admission failure and cancellation publish bounded session status (fixtures only)");
    }
}
