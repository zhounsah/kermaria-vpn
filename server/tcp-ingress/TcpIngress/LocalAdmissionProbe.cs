using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.TcpIngress;

/// <summary>A local engine and the policy explicitly approved for its data listener.</summary>
public sealed record LocalAdmissionSource(string BackendId, int StatusPort, string Organization,
    ulong PolicyRevision, string PolicySha256, Func<byte[]> ReadToken);

internal sealed class LocalAdmissionProbe
{
    private const string ProofHeader = "x-kvp-ingress-proof";
    private const int MaxObservationBytes = 4096;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 3
    };
    private static readonly HttpClient Http = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        MaxResponseHeadersLength = 8
    }) { Timeout = Timeout.InfiniteTimeSpan };

    private readonly LocalAdmissionSource source;
    private readonly Backend backend;
    private readonly TimeProvider clock;
    private readonly TimeSpan maxAge;
    private readonly Uri uri;

    internal LocalAdmissionProbe(LocalAdmissionSource source, Backend backend, TimeProvider clock, TimeSpan maxAge)
    {
        if (source.StatusPort is < 1 or > 65535 || !EngineId(source.Organization) ||
            source.PolicyRevision == 0 || !IsHexDigest(source.PolicySha256) || source.ReadToken is null)
            throw new ArgumentException("Invalid engine observation source.", nameof(source));
        this.source = source;
        this.backend = backend;
        this.clock = clock;
        this.maxAge = maxAge;
        uri = new Uri($"http://127.0.0.1:{source.StatusPort}/internal/v1/ingress-observation?organization={source.Organization}");
    }

    private static bool EngineId(string value) => value is { Length: > 0 and <= 64 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static bool IsHexDigest(string? value) => value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private sealed record Observation(int Version, string Mode, string Organization, string ObservedAtUnix,
        bool ListenerBound, bool AdmissionLoopRunning, bool PolicyTimeValid, string PolicyExpiresAtUnix,
        string PolicyRevision, string PolicySha256, bool ControlHealthy, string? BackendAddress, int? BackendPort);

    /// <summary>Return evidence for new connections, or null if any part of the observation is unavailable.</summary>
    internal async Task<Readiness?> ReadAsync(CancellationToken cancellation)
    {
        // The provider supplies a fresh buffer for each read. Ownership passes to this probe.
        byte[]? key = null;
        try
        {
            key = source.ReadToken();
            if (key is not { Length: >= 32 and <= 256 } ||
                !key.All(b => char.IsAsciiLetterOrDigit((char)b)))
                return null;
            var nonce = RandomNumberGenerator.GetBytes(32);
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Add("x-kvp-ingress-nonce", Convert.ToHexString(nonce));
            request.Headers.Add(ProofHeader, Convert.ToHexString(
                ComputeProof(key, "KVP ingress request v1\0"u8, nonce, Encoding.ASCII.GetBytes(source.Organization))));
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation)
                .ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK ||
                !response.Headers.TryGetValues(ProofHeader, out var proofs) ||
                response.Content.Headers.ContentType?.MediaType != "application/json" ||
                response.Content.Headers.ContentLength is > MaxObservationBytes)
                return null;
            using var proofValues = proofs.GetEnumerator();
            if (!proofValues.MoveNext() || !IsHexDigest(proofValues.Current)) return null;
            var proof = Convert.FromHexString(proofValues.Current);
            if (proofValues.MoveNext()) return null;

            var body = new byte[MaxObservationBytes + 1];
            int length = 0;
            await using var input = await response.Content.ReadAsStreamAsync(cancellation).ConfigureAwait(false);
            while (length < body.Length)
            {
                var received = await input.ReadAsync(body.AsMemory(length), cancellation).ConfigureAwait(false);
                if (received == 0) break;
                length += received;
            }
            if (length is 0 or > MaxObservationBytes ||
                !CryptographicOperations.FixedTimeEquals(proof,
                    ComputeProof(key, "KVP ingress response v1\0"u8, nonce, body.AsSpan(0, length))))
                return null;
            var observation = JsonSerializer.Deserialize<Observation>(body.AsSpan(0, length), JsonOptions);
            return CheckObservation(observation);
        }
        catch (Exception error) when (error is HttpRequestException or IOException or UnauthorizedAccessException
            or JsonException or CryptographicException or InvalidOperationException or ArgumentException or System.Security.SecurityException)
        {
            return null;
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
        }
    }

    private Readiness? CheckObservation(Observation? observation)
    {
        if (observation is not { Version: 1, Mode: "COMMERCIAL", ListenerBound: true,
                AdmissionLoopRunning: true, PolicyTimeValid: true, ControlHealthy: true } ||
            observation.Organization != source.Organization ||
            observation.PolicyRevision != source.PolicyRevision.ToString(CultureInfo.InvariantCulture) ||
            !string.Equals(observation.PolicySha256, source.PolicySha256, StringComparison.OrdinalIgnoreCase) ||
            !IPAddress.TryParse(observation.BackendAddress, out var address) ||
            !address.Equals(backend.Address.Address) || observation.BackendPort != backend.Address.Port ||
            !TryUnixTime(observation.ObservedAtUnix, out var observedAt) ||
            !TryUnixTime(observation.PolicyExpiresAtUnix, out var expiresAt))
            return null;
        var now = clock.GetUtcNow();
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

    internal static byte[] ComputeProof(ReadOnlySpan<byte> key, ReadOnlySpan<byte> domain,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> payload)
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        mac.AppendData(domain);
        mac.AppendData(nonce);
        mac.AppendData(payload);
        return mac.GetHashAndReset();
    }
}
