using System.IO;
using System.Net.Http;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kermaria.Agent;

// Local provisional 12.1 boundary. The trusted key and revision floor must be
// supplied by a protected policy provider, never by the signed document itself.
internal sealed record AlwaysOnPolicy(int Version, long Revision, string Mode, string Identity, string ProfileId,
    string Endpoint, DateTimeOffset NotBefore, DateTimeOffset Expires);
internal sealed record SignedAlwaysOnPolicy(byte[] Document, byte[] Signature, byte[] TrustedSpki, long RevisionFloor);
internal sealed record AlwaysOnIdentity(string Mode, string Id);
internal enum AlwaysOnSession { Disconnected, Connecting, Connected, Quarantine, Unknown }
internal interface IAlwaysOnPlatform
{
    Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop);
    Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop);
    // Connect must bind the actual existing profile and transport endpoint to the
    // verified policy, and reject conflicts with IPC/user-owned sessions.
    Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop);
    // Must return Unknown unless any active session matches the verified policy and identity.
    Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop);
    // Uses the controller's verified teardown and network journal reconciliation.
    Task DisconnectAndReconcileAsync(CancellationToken stop);
}
internal interface IAlwaysOnChallenge
{
    Task<bool> VerifyAsync(AlwaysOnPolicy policy, byte[] trustedSpki, CancellationToken stop);
}

internal static class AlwaysOnPolicyVerifier
{
    internal static AlwaysOnPolicy Verify(SignedAlwaysOnPolicy input, DateTimeOffset now)
    {
        if (input.Document is null || input.Document.Length is < 2 or > 16384 || input.Signature is null ||
            input.TrustedSpki is null || input.TrustedSpki.Length is < 1 or > 2048 || input.RevisionFloor < 1)
            throw new InvalidDataException("Enveloppe de politique invalide");
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(input.TrustedSpki, out var consumed);
        if (consumed != input.TrustedSpki.Length || key.KeySize != 256 || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7" ||
            !key.VerifyData(input.Document, input.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            throw new InvalidDataException("Signature de politique invalide");
        using var parsed = JsonDocument.Parse(input.Document, new JsonDocumentOptions { MaxDepth = 3 });
        if (parsed.RootElement.ValueKind != JsonValueKind.Object ||
            parsed.RootElement.EnumerateObject().GroupBy(x => x.Name, StringComparer.Ordinal).Any(x => x.Count() != 1))
            throw new InvalidDataException("Politique ambiguë");
        var policy = JsonSerializer.Deserialize<AlwaysOnPolicy>(input.Document,
            new JsonSerializerOptions { UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow, MaxDepth = 3 })
            ?? throw new InvalidDataException("Politique absente");
        if (policy.Version != 1 || policy.Revision < input.RevisionFloor || policy.Revision <= 0 ||
            policy.Mode is not ("machine" or "user") || string.IsNullOrWhiteSpace(policy.Identity) || policy.Identity.Length > 256 ||
            string.IsNullOrWhiteSpace(policy.ProfileId) || policy.ProfileId.Length > 64 ||
            policy.NotBefore > now || policy.Expires <= now || policy.Expires <= policy.NotBefore ||
            !Uri.TryCreate(policy.Endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment) ||
            uri.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            uri.AbsolutePath != "/" || uri.IsDefaultPort || uri.Port is < 1 or > 65535)
            throw new InvalidDataException("Politique hors validité ou invalide");
        return policy;
    }
}

// HTTPS performs normal OS certificate/name/revocation validation. The extra
// signed nonce binds this challenge to the exact signed endpoint and fresh request.
internal sealed class HttpsAlwaysOnChallenge(Func<HttpMessageHandler>? createHandler = null) : IAlwaysOnChallenge
{
    internal static byte[] Transcript(string endpoint, string nonce) => Encoding.UTF8.GetBytes("KERMARIA-ALWAYSON-CHALLENGE-1\n" + endpoint + "\n" + nonce);
    public async Task<bool> VerifyAsync(AlwaysOnPolicy policy, byte[] trustedSpki, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var handler = createHandler?.Invoke() ?? new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false,
            CheckCertificateRevocationList = true };
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(5) };
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(policy.Endpoint), "always-on/v1/challenge"));
        request.Content = new StringContent(nonce, Encoding.ASCII, "text/plain");
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength is > 1024) return false;
        await using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        byte[] buffer = new byte[1025]; int size = 0, count;
        while (size < buffer.Length && (count = await stream.ReadAsync(buffer.AsMemory(size), token).ConfigureAwait(false)) != 0) size += count;
        if (size != 64) return false;
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(trustedSpki, out int read);
        return read == trustedSpki.Length && key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7" && key.VerifyData(Transcript(policy.Endpoint, nonce), buffer.AsSpan(0, size),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }
}

internal sealed class AlwaysOnSupervisor(IAlwaysOnPlatform platform, IAlwaysOnChallenge challenge, Action<string> audit, IAlwaysOnRevisionJournal journal)
{
    private readonly ReconnectBackoff backoff = new();
    private bool blocked;
    private long highestRevision;
    private byte[]? lastPolicyHash;
    private bool managed;

    internal async Task<TimeSpan?> StepAsync(CancellationToken stop)
    {
        if (blocked) return null;
        try
        {
            var envelope = await platform.ReadPolicyAsync(stop).ConfigureAwait(false);
            if (envelope is null)
                return managed ? await BlockAsync("policy_unavailable", stop).ConfigureAwait(false) : TimeSpan.FromSeconds(30);
            var policy = AlwaysOnPolicyVerifier.Verify(envelope, DateTimeOffset.UtcNow);
            var hash = SHA256.HashData(envelope.Document);
            if (policy.Revision < highestRevision || (policy.Revision == highestRevision && lastPolicyHash is not null &&
                !CryptographicOperations.FixedTimeEquals(hash, lastPolicyHash))) throw new InvalidDataException("Révision incohérente");
            journal.Accept(policy.Revision, hash, SHA256.HashData(envelope.TrustedSpki));
            highestRevision = policy.Revision;
            lastPolicyHash = hash;
            var identity = await platform.ReadIdentityAsync(stop).ConfigureAwait(false);
            if (identity is null || identity.Mode != policy.Mode || identity.Id != policy.Identity)
                return await BlockAsync("identity", stop).ConfigureAwait(false);
            var state = await platform.ReadSessionAsync(policy, stop).ConfigureAwait(false);
            if (state is AlwaysOnSession.Quarantine or AlwaysOnSession.Unknown)
                return await BlockAsync("session_unconfirmed", stop).ConfigureAwait(false);
            if (!await challenge.VerifyAsync(policy, envelope.TrustedSpki, stop).ConfigureAwait(false))
                return await BlockAsync("challenge", stop).ConfigureAwait(false);
            if (policy.Expires <= DateTimeOffset.UtcNow)
                return await BlockAsync("expired", stop).ConfigureAwait(false);
            if (state == AlwaysOnSession.Disconnected)
            {
                managed = true; // set before the request: the result may be uncertain
                await platform.RequestConnectAsync(policy, stop).ConfigureAwait(false);
            }
            else if (state == AlwaysOnSession.Connected)
                backoff.ResetAfterVerifiedConnected();
            return TimeSpan.FromSeconds(5);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch (HttpRequestException) { return await TransientAsync(stop).ConfigureAwait(false); }
        catch (TimeoutException) { return await TransientAsync(stop).ConfigureAwait(false); }
        catch (TaskCanceledException) { return await TransientAsync(stop).ConfigureAwait(false); }
        catch (Exception) { return await BlockAsync("policy_or_platform", stop).ConfigureAwait(false); }
    }
    private async Task<TimeSpan?> TransientAsync(CancellationToken stop)
    {
        try { if (managed) await platform.DisconnectAndReconcileAsync(stop).ConfigureAwait(false); managed = false; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch { blocked = true; try { audit("cleanup_unconfirmed"); } catch { } return null; }
        return backoff.Next(ReconnectFailure.TransportUnavailable);
    }
    private async Task<TimeSpan?> BlockAsync(string reason, CancellationToken stop)
    {
        blocked = true;
        try { audit(reason); } catch { }
        // The platform must throw if revocation, route or DNS cleanup is uncertain.
        try { if (managed) await platform.DisconnectAndReconcileAsync(stop).ConfigureAwait(false); managed = false; }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { throw; }
        catch { try { audit("cleanup_unconfirmed"); } catch { } }
        return null;
    }
    internal async Task RunAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            var delay = await StepAsync(stop).ConfigureAwait(false);
            await Task.Delay(delay ?? Timeout.InfiniteTimeSpan, stop).ConfigureAwait(false);
        }
    }
}

// Safe integration stub until the signed 12.1 policy, identity and controller
// adapters are provisioned. It never fabricates a profile, key or session.
internal sealed class UnavailableAlwaysOnPlatform : IAlwaysOnPlatform
{
    public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => Task.FromResult<SignedAlwaysOnPolicy?>(null);
    public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => throw new InvalidOperationException();
    public Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop) => throw new InvalidOperationException();
    public Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop) => throw new InvalidOperationException();
    public Task DisconnectAndReconcileAsync(CancellationToken stop) => throw new InvalidOperationException();
}
