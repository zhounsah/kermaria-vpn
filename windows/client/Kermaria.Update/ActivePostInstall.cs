namespace Kermaria.Update;
internal static class ActivePostInstall
{
    internal static async Task<bool> VerifyAndReleaseAsync(Func<Task<bool>> verify, Func<Task> release)
    {
        if (!await verify().ConfigureAwait(false)) return false;
        await release().ConfigureAwait(false);
        return true;
    }
    internal static T RunAndRestart<T>(Func<T> operation, Action restart)
    {
        try { return operation(); }
        finally { restart(); }
    }
}
