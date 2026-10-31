namespace Kermaria.Client;

// Pure LAB_ONLY scheduling model: it performs no DNS lookup, socket connection or routing.
public sealed class ReconnectPlan
{
    readonly string[] endpoints;
    int failures;
    public ReconnectPlan(IEnumerable<string> configuredEndpoints)
    {
        endpoints = configuredEndpoints.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).Take(16).ToArray();
    }
    public (string Endpoint, TimeSpan Delay)? Next(bool networkAvailable)
    {
        if (!networkAvailable || endpoints.Length == 0) return null;
        var index = failures % endpoints.Length;
        var delay = TimeSpan.FromSeconds(Math.Min(60, 1 << Math.Min(failures, 6)));
        if (failures < int.MaxValue) failures++;
        return (endpoints[index], delay);
    }
    public void Reset() => failures = 0;
}
