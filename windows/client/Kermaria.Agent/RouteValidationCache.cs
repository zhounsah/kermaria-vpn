using System.Runtime.ExceptionServices;

namespace Kermaria.Agent;

// Les notifications invalident l'instantané ; la borne monotone sert de filet
// de sécurité. Un échec reste terminal pour cette session.
internal sealed class RouteValidationCache(Action validate, Func<long> generation, TimeProvider? clock = null)
{
    private readonly object gate = new();
    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private static readonly TimeSpan MaximumAge = TimeSpan.FromSeconds(1);
    private bool valid;
    private long checkedGeneration, checkedAt;
    private ExceptionDispatchInfo? failure;

    internal void Check(bool force = false)
    {
        lock (gate)
        {
            failure?.Throw();
            long version = generation(), now = time.GetTimestamp();
            var age = time.GetElapsedTime(checkedAt, now);
            if (!force && valid && version == checkedGeneration && age >= TimeSpan.Zero && age < MaximumAge) return;
            try
            {
                for (int attempt = 0; attempt < 3; attempt++)
                {
                    version = generation();
                    validate();
                    if (version != generation()) continue;
                    checkedGeneration = version;
                    checkedAt = time.GetTimestamp();
                    valid = true;
                    return;
                }
                throw new IOException("Table de routage instable pendant sa vérification");
            }
            catch (Exception error)
            {
                valid = false;
                failure = ExceptionDispatchInfo.Capture(error);
                throw;
            }
        }
    }
}
