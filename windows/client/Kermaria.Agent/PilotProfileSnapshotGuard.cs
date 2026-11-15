namespace Kermaria.Agent;

internal static class PilotProfileSnapshotGuard
{
    // Only before opening any session resource. A local configuration refusal
    // must not masquerade as an unconfirmed kernel lease requiring quarantine.
    internal static void BeforeOpeningSession(Func<bool> stillAuthorized, Action<string> report)
    {
        if (stillAuthorized()) return;
        report("session_cleanup_no_lease");
        throw new UnauthorizedAccessException("Current protected manifest no longer authorizes this session snapshot");
    }
}
