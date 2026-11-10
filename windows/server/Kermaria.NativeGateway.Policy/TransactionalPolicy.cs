namespace Kermaria.NativeGateway.Policy;

/// <summary>Autorisation émise et vérifiée par le contrôle serveur ; aucune primitive d'identité ici.</summary>
public interface IServerAuthorization { void Check(); }

/// <summary>Adaptateur transactionnel ; implémentation native distincte et contrôles de propriété obligatoires.</summary>
public interface IPolicySession : IDisposable
{
    void Begin();
    void Add(PolicyRule rule);
    void Commit();
    void Abort();
}

public static class TransactionalPolicy
{
    /// <summary>En cas d'échec, annule ; si l'annulation échoue aussi, conserve les deux erreurs.</summary>
    public static void Apply(IPolicySession session, IEnumerable<PolicyRule> rules, IServerAuthorization authorization)
    {
        ArgumentNullException.ThrowIfNull(session);
        ArgumentNullException.ThrowIfNull(rules);
        ArgumentNullException.ThrowIfNull(authorization);
        authorization.Check();
        var materialized = rules.ToArray();
        if (materialized.Length == 0) throw new ArgumentException("Ensemble de règles vide.", nameof(rules));
        session.Begin();
        try
        {
            foreach (var rule in materialized) { authorization.Check(); session.Add(rule); }
            authorization.Check();
            session.Commit();
        }
        catch (Exception e)
        {
            try { session.Abort(); }
            catch (Exception abort) { throw new AggregateException("Échec de la transaction et de son annulation.", e, abort); }
            throw;
        }
    }
}
