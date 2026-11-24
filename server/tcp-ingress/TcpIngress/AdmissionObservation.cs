using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.TcpIngress;

internal sealed record AdmissionObservation(int Version, string Mode, string Organization, string ObservedAtUnix,
    bool ListenerBound, bool AdmissionLoopRunning, bool PolicyTimeValid, string PolicyExpiresAtUnix,
    string PolicyRevision, string PolicySha256, bool ControlHealthy, string? BackendAddress, int? BackendPort)
{
    internal static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 4
    };

    internal static bool IsId(string? id) => id is { Length: > 0 and <= 64 } &&
        id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static bool IsSha256(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);

    internal static bool IsPolicyExpected(string? organization, ulong revision, string? sha256) =>
        IsId(organization) && revision != 0 && IsSha256(sha256);

    internal Readiness? Check(Backend backend, string organization, ulong policyRevision, string policySha256,
        DateTimeOffset now, TimeSpan maxAge)
    {
        if (Version != 1 || Mode != "COMMERCIAL" || !ListenerBound || !AdmissionLoopRunning ||
            !PolicyTimeValid || !ControlHealthy || Organization != organization ||
            PolicyRevision != policyRevision.ToString(CultureInfo.InvariantCulture) ||
            !string.Equals(PolicySha256, policySha256, StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(BackendAddress, out var address) ||
            !address.Equals(backend.Address.Address) || BackendPort != backend.Address.Port ||
            !TryUnixTime(ObservedAtUnix, out var observedAt) ||
            !TryUnixTime(PolicyExpiresAtUnix, out var expiresAt))
            return null;
        return observedAt <= now && now - observedAt < maxAge && now < expiresAt
            ? new Readiness(backend.Id, Ready: true, observedAt) { ValidUntil = expiresAt }
            : null;
    }

    private static bool TryUnixTime(string value, out DateTimeOffset time)
    {
        time = default;
        if (!long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) ||
            seconds is < 0 or > 253402300799)
            return false;
        time = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }
}

internal sealed record AdmissionSample(AdmissionObservation Observation, Readiness Readiness);
