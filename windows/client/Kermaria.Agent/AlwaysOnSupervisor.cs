using System.IO;
using System.Net.Http;
using System.Net;
using System.Security.Authentication;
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
// The installed implementation must bind the returned bytes to protected open
// handles, reject reparse/ancestor substitution, and obtain the pin independently.
// Its revision authority must survive coordinated rollback of the local journals.
// No installed implementation exists yet; a test double is not evidence of these properties.
internal sealed record AlwaysOnTrustMaterial(byte[] KeySha256, long RevisionFloor);
internal interface IAlwaysOnTrustAuthority
{
    Task<AlwaysOnTrustMaterial?> VerifySourceAsync(SignedAlwaysOnPolicy snapshot, CancellationToken stop);
    Task<bool> AcceptRevisionAsync(long revision, byte[] documentHash, byte[] keyHash, CancellationToken stop);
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
    // 12.2 production boundary: do not silently negotiate TLS 1.2.
    // Keep OS chain, hostname and online certificate revocation checks.
    internal static HttpClientHandler CreateProductionHandler() => new()
    {
        AllowAutoRedirect = false,
        UseProxy = false,
        UseCookies = false,
        CheckCertificateRevocationList = true,
        SslProtocols = SslProtocols.Tls13
    };
    internal static byte[] Transcript(string endpoint, string nonce) => Encoding.UTF8.GetBytes("KERMARIA-ALWAYSON-CHALLENGE-1\n" + endpoint + "\n" + nonce);
    public async Task<bool> VerifyAsync(AlwaysOnPolicy policy, byte[] trustedSpki, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(5));
        var token = deadline.Token;
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var handler = createHandler?.Invoke() ?? CreateProductionHandler();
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

internal sealed class ClientPolicyUnavailableException(Exception inner, bool sessionMayExist = false)
    : IOException("Politique machine indisponible", inner)
{
    internal bool SessionMayExist { get; } = sessionMayExist;
}

internal sealed class AlwaysOnSupervisor(IAlwaysOnPlatform platform, IAlwaysOnChallenge challenge, Action<string> audit, IAlwaysOnRevisionJournal journal, IAlwaysOnTrustAuthority? trust = null, TimeSpan? shutdownCleanupLimit = null)
{
    // The cancellation deadline is not enough if a platform ignores the token.
    // Bound the supervisor shutdown wait as well; keep state blocked on timeout.
    private readonly TimeSpan cleanupLimit = shutdownCleanupLimit is { } requested &&
        requested > TimeSpan.Zero && requested <= TimeSpan.FromSeconds(5)
        ? requested : TimeSpan.FromSeconds(5);
    private readonly ReconnectBackoff backoff = new();
    private bool blocked;
    private long highestRevision;
    private byte[]? lastPolicyHash;
    private bool managed;
    private bool cleanupUnconfirmed;
    private bool unavailableReported;

    internal async Task<TimeSpan?> StepAsync(CancellationToken stop)
    {
        if (blocked) return null;
        string stage = "policy";
        try
        {
            stop.ThrowIfCancellationRequested();
            var envelope = await platform.ReadPolicyAsync(stop).ConfigureAwait(false);
            if (envelope is null)
            {
                if (managed) return await BlockAsync("policy_unavailable", stop).ConfigureAwait(false);
                if (!unavailableReported) { Audit("policy_unavailable"); unavailableReported = true; }
                return TimeSpan.FromSeconds(30);
            }
            unavailableReported = false;
            // Never retain mutable arrays owned by the platform across awaits.
            var snapshot = CopyEnvelope(envelope);
            stage = "trust";
            if (trust is null) return await BlockAsync("trust_unavailable", stop).ConfigureAwait(false);
            var material = await trust.VerifySourceAsync(CopyEnvelope(snapshot), stop).ConfigureAwait(false);
            if (material?.KeySha256 is null || material.KeySha256.Length != 32 || material.RevisionFloor < 1 ||
                !CryptographicOperations.FixedTimeEquals(material.KeySha256, SHA256.HashData(snapshot.TrustedSpki)))
                return await BlockAsync("trust_unconfirmed", stop).ConfigureAwait(false);
            // The floor comes from the independent authority, never the envelope.
            snapshot = snapshot with { RevisionFloor = material.RevisionFloor };
            stage = "policy";
            var verifiedAt = DateTimeOffset.UtcNow;
            var policy = AlwaysOnPolicyVerifier.Verify(snapshot, verifiedAt);
            var hash = SHA256.HashData(snapshot.Document);
            stage = "revision";
            if (policy.Revision < highestRevision || (policy.Revision == highestRevision && lastPolicyHash is not null &&
                !CryptographicOperations.FixedTimeEquals(hash, lastPolicyHash))) throw new InvalidDataException("Révision incohérente");
            var keyHash = SHA256.HashData(snapshot.TrustedSpki);
            if (!await trust.AcceptRevisionAsync(policy.Revision, hash.ToArray(), keyHash.ToArray(), stop).ConfigureAwait(false))
                return await BlockAsync("revision_unconfirmed", stop).ConfigureAwait(false);
            journal.Accept(policy.Revision, hash.ToArray(), keyHash.ToArray());
            highestRevision = policy.Revision;
            lastPolicyHash = hash;
            stage = "identity";
            var identity = await platform.ReadIdentityAsync(stop).ConfigureAwait(false);
            if (identity is null || identity.Mode != policy.Mode || identity.Id != policy.Identity)
                return await BlockAsync("identity", stop).ConfigureAwait(false);
            stage = "session";
            var state = await platform.ReadSessionAsync(policy, stop).ConfigureAwait(false);
            if (state is not (AlwaysOnSession.Disconnected or AlwaysOnSession.Connecting or AlwaysOnSession.Connected))
                return await BlockAsync("session_unconfirmed", stop).ConfigureAwait(false);
            stage = "challenge";
            if (!await challenge.VerifyAsync(policy, snapshot.TrustedSpki.ToArray(), stop).ConfigureAwait(false))
                return await BlockAsync("challenge", stop).ConfigureAwait(false);
            stop.ThrowIfCancellationRequested();
            var checkedAt = DateTimeOffset.UtcNow;
            if (checkedAt < verifiedAt || checkedAt < policy.NotBefore || checkedAt >= policy.Expires)
                return await BlockAsync("expired", stop).ConfigureAwait(false);
            // Revalidate even an existing Connecting/Connected session: source,
            // authority, identity or ownership may have changed during the challenge.
            // The adapter must still bind the final connect atomically to these values.
            stage = "trust";
            var current = await platform.ReadPolicyAsync(stop).ConfigureAwait(false);
            if (current is null) return await BlockAsync("policy_unavailable", stop).ConfigureAwait(false);
            var currentSnapshot = CopyEnvelope(current);
            var currentMaterial = await trust.VerifySourceAsync(CopyEnvelope(currentSnapshot), stop).ConfigureAwait(false);
            // Accepting this policy may durably advance the independent floor.
            if (currentMaterial?.KeySha256 is null || currentMaterial.KeySha256.Length != 32 ||
                currentMaterial.RevisionFloor < material.RevisionFloor ||
                currentMaterial.RevisionFloor > policy.Revision ||
                !CryptographicOperations.FixedTimeEquals(currentMaterial.KeySha256, keyHash) ||
                !CryptographicOperations.FixedTimeEquals(currentSnapshot.Document, snapshot.Document) ||
                !CryptographicOperations.FixedTimeEquals(currentSnapshot.Signature, snapshot.Signature) ||
                !CryptographicOperations.FixedTimeEquals(currentSnapshot.TrustedSpki, snapshot.TrustedSpki) ||
                !await trust.AcceptRevisionAsync(policy.Revision, hash.ToArray(), keyHash.ToArray(), stop).ConfigureAwait(false))
                return await BlockAsync("trust_unconfirmed", stop).ConfigureAwait(false);
            stage = "identity";
            var currentIdentity = await platform.ReadIdentityAsync(stop).ConfigureAwait(false);
            if (currentIdentity is null || currentIdentity.Mode != policy.Mode || currentIdentity.Id != policy.Identity)
                return await BlockAsync("identity", stop).ConfigureAwait(false);
            stage = "session";
            var currentState = await platform.ReadSessionAsync(policy, stop).ConfigureAwait(false);
            if (currentState is not (AlwaysOnSession.Disconnected or AlwaysOnSession.Connecting or AlwaysOnSession.Connected))
                return await BlockAsync("session_unconfirmed", stop).ConfigureAwait(false);
            stop.ThrowIfCancellationRequested();
            var revalidatedAt = DateTimeOffset.UtcNow;
            if (revalidatedAt < checkedAt || revalidatedAt < policy.NotBefore || revalidatedAt >= policy.Expires)
                return await BlockAsync("expired", stop).ConfigureAwait(false);
            if (state == AlwaysOnSession.Disconnected && currentState == AlwaysOnSession.Disconnected)
            {
                managed = true; // set before the request: the result may be uncertain
                stage = "connect";
                await platform.RequestConnectAsync(policy, stop).ConfigureAwait(false);
            }
            else if (currentState == AlwaysOnSession.Connected)
                backoff.ResetAfterVerifiedConnected();
            return TimeSpan.FromSeconds(5);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { Audit("service_stopping"); throw; }
        catch (ClientPolicyUnavailableException)
        {
            Audit("policy_unavailable");
            if (stage == "connect" && !await CleanupAsync(stop).ConfigureAwait(false)) return null;
            return TimeSpan.FromSeconds(5);
        }
        catch (Exception ex) when (ex is HttpRequestException or TimeoutException or TaskCanceledException)
        {
            if (stage is not ("challenge" or "connect")) return await BlockAsync(StageReason(stage), stop).ConfigureAwait(false);
            Audit("transport_unavailable");
            return await TransientAsync(stop).ConfigureAwait(false);
        }
        catch (Exception) { return await BlockAsync(StageReason(stage), stop).ConfigureAwait(false); }
    }
    private static SignedAlwaysOnPolicy CopyEnvelope(SignedAlwaysOnPolicy input)
    {
        if (input.Document is null || input.Document.Length is < 2 or > 16384 ||
            input.Signature is null || input.Signature.Length != 64 ||
            input.TrustedSpki is null || input.TrustedSpki.Length is < 1 or > 2048)
            throw new InvalidDataException("Enveloppe de politique invalide");
        return new(input.Document.ToArray(), input.Signature.ToArray(), input.TrustedSpki.ToArray(), input.RevisionFloor);
    }
    private async Task<TimeSpan?> TransientAsync(CancellationToken stop)
    {
        if (!await CleanupAsync(stop).ConfigureAwait(false)) return null;
        return backoff.Next(ReconnectFailure.TransportUnavailable);
    }
    private async Task<TimeSpan?> BlockAsync(string reason, CancellationToken stop)
    {
        blocked = true;
        Audit(reason);
        await CleanupAsync(stop).ConfigureAwait(false);
        return null;
    }
    private async Task<bool> CleanupAsync(CancellationToken stop)
    {
        if (!managed) return true;
        // Once an operation is uncertain it may still mutate OS state. Never
        // start a second teardown or reconnect without external reconciliation.
        if (cleanupUnconfirmed) return false;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(cleanupLimit);
        try
        {
            var cleanup = platform.DisconnectAndReconcileAsync(deadline.Token);
            // Observe a late fault from a provider which ignores cancellation.
            _ = cleanup.ContinueWith(t => { _ = t.Exception; }, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            await cleanup.WaitAsync(deadline.Token).ConfigureAwait(false);
            managed = false;
            return true;
        }
        catch
        {
            blocked = true;
            cleanupUnconfirmed = true;
            Audit("cleanup_unconfirmed");
            stop.ThrowIfCancellationRequested();
            return false;
        }
    }
    // The service wraps these fixed reason codes in its structured LAB_ONLY event;
    // never pass policy, identity, endpoint, exception messages or secrets here.
    private void Audit(string reason) { try { audit(reason); } catch { } }
    private static string StageReason(string stage) => stage switch {
        "policy" => "policy_unconfirmed", "revision" => "revision_unconfirmed", "identity" => "identity_unconfirmed",
        "session" => "session_unconfirmed", "challenge" => "challenge_unconfirmed", "trust" => "trust_unconfirmed", _ => "connect_unconfirmed"
    };
    internal async Task RunAsync(CancellationToken stop)
    {
        try
        {
            while (!stop.IsCancellationRequested)
            {
                var delay = await StepAsync(stop).ConfigureAwait(false);
                await Task.Delay(delay ?? Timeout.InfiniteTimeSpan, stop).ConfigureAwait(false);
            }
        }
        finally
        {
            // The service token is already cancelled on shutdown. A request may
            // have taken effect even if its acknowledgement was interrupted.
            if (managed && !cleanupUnconfirmed)
            {
                blocked = true;
                await CleanupAsync(CancellationToken.None).ConfigureAwait(false);
            }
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
