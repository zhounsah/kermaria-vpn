namespace Kermaria.Agent;

// No unauthenticated fallback can produce network authority.
internal sealed class EffectivePolicyUnavailableException : Exception
{
    internal EffectivePolicyUnavailableException() : base("Politique L3 effective et liée à la session indisponible") { }
}
