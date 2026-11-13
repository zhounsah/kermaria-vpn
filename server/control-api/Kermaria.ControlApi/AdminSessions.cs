using System.Security.Cryptography;
using System.Text;

// Sessions d'administration locales, distinctes des sessions VPN.
public sealed class AdminSessions(TimeProvider clock)
{
    private readonly object gate = new();
    private readonly Dictionary<string, Session> sessions = new(StringComparer.Ordinal);
    public sealed record Session(Principal Principal, string Csrf, DateTimeOffset Expires);
    private static string RandomValue() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    private static string Key(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    public (string Cookie, Session Value)? Create(Principal principal)
    {
        lock (gate) {
            foreach (var expired in sessions.Where(x => x.Value.Expires <= clock.GetUtcNow()).Select(x => x.Key).ToArray()) sessions.Remove(expired);
            if (sessions.Count >= 1024) return null;
            var token = RandomValue();
            var session = new Session(principal, RandomValue(), clock.GetUtcNow().AddMinutes(15));
            sessions.Add(Key(token), session);
            return (token, session);
        }
    }
    public Session? Find(string? token)
    {
        if (token is null || token.Length != 43 || token.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))) return null;
        lock (gate) {
            var key = Key(token);
            if (!sessions.TryGetValue(key, out var value)) return null;
            if (value.Expires <= clock.GetUtcNow()) { sessions.Remove(key); return null; }
            return value;
        }
    }
    public void Revoke(string? token) { if (token is { Length: 43 }) lock (gate) sessions.Remove(Key(token)); }
    public static bool Same(string? a, string? b) {
        if (a is null || b is null) return false;
        var left = Encoding.UTF8.GetBytes(a); var right = Encoding.UTF8.GetBytes(b);
        return left.Length == right.Length && CryptographicOperations.FixedTimeEquals(left, right);
    }
}
