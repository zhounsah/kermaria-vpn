using System.Reflection;
using Microsoft.AspNetCore.Http;

// Pure synthetic authority snapshot; no issuer, credentials, daemon or network.
internal static class SiteToSiteAuthorizationDiagnosticsTests
{
    internal static void Run()
    {
        var api = typeof(CommercialPolicyAuthoringApi);
        var stateType = api.GetNestedType("AuthorityState", BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        var resolve = api.GetMethod("ResolveEnginePolicySnapshot", BindingFlags.Static | BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        var require = api.GetMethod("RequireLocalIpsecAuthority", BindingFlags.Static | BindingFlags.NonPublic) ?? throw new InvalidOperationException();
        string hash = new('a', 64);
        object latest = new { artifactIntegrityVerified = true, revision = 2UL, profileSha256 = hash,
            documentPath = "fixture-policy", signaturePath = "fixture-signature", historyPath = "fixture-history" };
        object Trust(bool chain, bool isExpired = true) => new { expired = isExpired, pinsVerified = true, chainVerified = chain,
            matchesLatestPublication = true, checkpoint = new { revision = 2UL }, publicKeySha256 = hash,
            trustSha256 = hash, trustPath = "fixture-trust", checkpointPath = "fixture-checkpoint" };
        object State(bool chain, bool ready = false, bool isExpired = true) => Activator.CreateInstance(stateType, BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
            null, ["fixture-authority", "fixture-org", "fixture-issuer", "fixture-public", hash, latest, Trust(chain, isExpired), "registered", ready], null)
            ?? throw new InvalidOperationException();
        void MustRefuse(object state, bool allowExpired)
        {
            try { _ = resolve.Invoke(null, [state, "fixture-org", "fixture-authority", allowExpired]); }
            catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { return; }
            throw new InvalidOperationException("unready authority was accepted");
        }
        MustRefuse(State(chain: true), allowExpired: false);
        MustRefuse(State(chain: false), allowExpired: true);
        try { _ = require.Invoke(null, [State(chain: true), "fixture-org", "fixture-authority"]); throw new InvalidOperationException("expired authority accepted"); }
        catch (TargetInvocationException error) when (error.InnerException is CommercialPolicyAuthoringApi.LocalIpsecPolicyExpiredException expired && expired.Message == "site_ipsec_policy_expired") { }
        try { _ = require.Invoke(null, [State(chain: true, ready: true), "fixture-org", "fixture-authority"]); throw new InvalidOperationException("inconsistent expired authority accepted"); }
        catch (TargetInvocationException error) when (error.InnerException is CommercialPolicyAuthoringApi.LocalIpsecPolicyExpiredException) { }
        try { _ = require.Invoke(null, [State(chain: false), "fixture-org", "fixture-authority"]); throw new InvalidOperationException("unverified authority accepted"); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { }
        try { _ = require.Invoke(null, [State(chain: true), "wrong-org", "fixture-authority"]); throw new InvalidOperationException("wrong organization accepted"); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { }
        try { _ = require.Invoke(null, [State(chain: true, isExpired: false), "fixture-org", "fixture-authority"]); throw new InvalidOperationException("unknown state accepted"); }
        catch (TargetInvocationException error) when (error.InnerException is InvalidDataException) { }
        _ = require.Invoke(null, [State(chain: true, ready: true, isExpired: false), "fixture-org", "fixture-authority"]);
        bool audited = false;
        var refusal = CommercialIpsecRuntime.ExpiredPolicyRefusal(() => audited = true);
        if (!audited || refusal is not IStatusCodeHttpResult { StatusCode: 409 } ||
            refusal is not IValueHttpResult value || System.Text.Json.JsonSerializer.Serialize(value.Value) != "{\"error\":\"site_ipsec_policy_expired\"}")
            throw new InvalidOperationException("verified expiry was not audited as a bounded refusal");
        try { _ = CommercialIpsecRuntime.ExpiredPolicyRefusal(() => throw new IOException("fixture audit unavailable")); throw new InvalidOperationException("failed audit accepted"); }
        catch (IOException error) when (error.Message == "fixture audit unavailable") { }
        var recovery = resolve.Invoke(null, [State(chain: true), "fixture-org", "fixture-authority", true]);
        if (recovery is not Dictionary<string, string> files || files["trustAnchorSha256"] != hash)
            throw new InvalidOperationException("verified expired recovery selection changed");

        var observed = new CommercialSessionsApi.EngineLocalPolicy(1, "COMMERCIAL", "engine", "fixture-org", null, "3", hash, []);
        bool Match(CommercialSessionsApi.EngineLocalPolicy? policy) =>
            CommercialPolicyAuthoringApi.MatchesObservedIpsecPolicy("fixture-org", 3, hash, policy);
        if (!Match(observed) || Match(null) || Match(observed with { PolicyRevision = "2" }) ||
            Match(observed with { PolicySha256 = new string('b', 64) }) ||
            Match(observed with { Organization = "other-org" }) || Match(observed with { Mode = "LAB_ONLY" }) ||
            Match(observed with { Source = "configuration" }) || Match(observed with { Hub = "fixture-hub" }))
            throw new InvalidOperationException("IPsec authorization accepted an unobserved or different engine policy");
        audited = false;
        var unconfirmed = CommercialIpsecRuntime.UnconfirmedPolicyRefusal(() => audited = true);
        if (!audited || unconfirmed is not IStatusCodeHttpResult { StatusCode: 409 } ||
            unconfirmed is not IValueHttpResult unconfirmedValue ||
            System.Text.Json.JsonSerializer.Serialize(unconfirmedValue.Value) != "{\"error\":\"site_ipsec_policy_not_applied\"}")
            throw new InvalidOperationException("unconfirmed engine policy was not audited as a bounded refusal");
        try { _ = CommercialIpsecRuntime.UnconfirmedPolicyRefusal(() => throw new IOException("fixture audit unavailable")); throw new InvalidOperationException("failed audit accepted"); }
        catch (IOException error) when (error.Message == "fixture audit unavailable") { }

        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var active = CommercialIpsecRuntime.RunLocalIpsecChange("activate", async () => {
            entered.SetResult(); await release.Task; return Results.StatusCode(204);
        }, CancellationToken.None);
        try
        {
            entered.Task.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            bool concurrentRan = false;
            var concurrent = CommercialIpsecRuntime.RunLocalIpsecChange("activate", () => {
                concurrentRan = true; return Task.FromResult<IResult>(Results.StatusCode(204));
            }, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            if (concurrentRan || concurrent is not IStatusCodeHttpResult { StatusCode: 409 })
                throw new InvalidOperationException("IPsec operation ran while the policy gate was held");
            var stop = CommercialIpsecRuntime.RunLocalIpsecChange("deactivate", () => Task.FromResult<IResult>(Results.StatusCode(204)), CancellationToken.None)
                .WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            if (stop is not IStatusCodeHttpResult { StatusCode: 204 })
                throw new InvalidOperationException("IPsec deactivation was blocked by the policy gate");
        }
        finally { release.TrySetResult(); }
        if (active.WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult() is not IStatusCodeHttpResult { StatusCode: 204 })
            throw new InvalidOperationException("protected IPsec operation did not complete");
        var next = CommercialIpsecRuntime.RunLocalIpsecChange("activate", () => Task.FromResult<IResult>(Results.StatusCode(204)), CancellationToken.None)
            .WaitAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
        if (next is not IStatusCodeHttpResult { StatusCode: 204 })
            throw new InvalidOperationException("policy gate was not released");
        try { _ = CommercialIpsecRuntime.RunLocalIpsecChange("unknown", () => Task.FromResult<IResult>(Results.StatusCode(204)), CancellationToken.None); throw new InvalidOperationException("unknown IPsec action accepted"); }
        catch (ArgumentException) { }
    }
}
