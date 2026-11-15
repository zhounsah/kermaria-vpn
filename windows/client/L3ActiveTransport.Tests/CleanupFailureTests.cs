using System.Security.Authentication;
using Kermaria.Agent;

internal static class CleanupFailureTests
{
    internal static async Task Run()
    {
        var authentication = new AuthenticationException("authorization lost");
        var cleanupError = new IOException("removal failed");
        try
        {
            await WintunDevice.RunWithCleanupAsync(() => Task.FromException(authentication),
                () => ValueTask.FromException(cleanupError));
            throw new Exception("Les erreurs de session et de nettoyage ont été perdues");
        }
        catch (AggregateException error)
        {
            if (error.InnerExceptions.Count != 2 ||
                !error.InnerExceptions.Any(e => ReferenceEquals(e, authentication)) ||
                !error.InnerExceptions.Any(e => ReferenceEquals(e, cleanupError)) ||
                ActiveConnectionPolicy.Retryable(error))
                throw new Exception("Les deux causes et le refus de reprise doivent être conservés", error);
        }

        var bodyError = new IOException("transport lost");
        int cleaned = 0;
        try
        {
            await WintunDevice.RunWithCleanupAsync(() => Task.FromException(bodyError), () => {
                cleaned++;
                return ValueTask.CompletedTask;
            });
            throw new Exception("L'erreur de session a été perdue");
        }
        catch (IOException error) when (ReferenceEquals(error, bodyError))
        {
            if (cleaned != 1 || !ActiveConnectionPolicy.Retryable(error))
                throw new Exception("Nettoyage ou politique de reprise incorrects", error);
        }

        var failedCleanup = new IOException("retirement unconfirmed");
        try
        {
            await WintunDevice.RunWithCleanupAsync(() => Task.CompletedTask,
                () => ValueTask.FromException(failedCleanup));
            throw new Exception("Le nettoyage non confirmé a été accepté");
        }
        catch (WintunCleanupUnconfirmedException error)
        {
            if ((Exception)error is IOException || !ReferenceEquals(error.InnerException, failedCleanup) ||
                ActiveConnectionPolicy.Retryable(error))
                throw new Exception("Le nettoyage incertain doit être terminal et conserver sa cause", error);
        }

        int snapshots = 0;
        Guid id = Guid.NewGuid();
        try
        {
            await WintunDevice.WaitForOwnedRemovalAsync(id, observed => {
                if (observed != id) throw new Exception("GUID incorrect");
                snapshots++;
                Thread.Sleep(150);
                return false;
            }, TimeSpan.FromMilliseconds(50), CancellationToken.None);
            throw new Exception("Une observation d'absence tardive a été acceptée");
        }
        catch (InvalidOperationException error)
        {
            if (snapshots != 1 || ActiveConnectionPolicy.Retryable(error))
                throw new Exception("L'observation tardive doit être terminale", error);
        }
        Console.WriteLine("PASS : causes de session/nettoyage, politique de reprise et observation PnP tardive (doubles)");
    }
}
