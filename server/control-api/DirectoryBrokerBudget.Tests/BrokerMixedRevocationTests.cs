using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kermaria.Configuration;

internal static class BrokerMixedRevocationTests
{
    internal static async Task Run(string fixtureParent)
    {
        string root = Path.Combine(fixtureParent, "mixed-revocation-" + Guid.NewGuid().ToString("N"));
        var product = new ConfigurationStore(root);
        const string org = "fixture-org", hub = "fixture-hub";
        product.Commit(ProductConfiguration.Empty with { Organizations = [new(org, "Fixture")], Hubs = [new(hub, org)] }, 0, "fixture", "test");
        new RadiusHubSettingsStore(root).Commit(product, org, hub, 0, new RadiusHubProvider("localhost", 2083, "fixture-nas", new string('a', 64)), "fixture", "test");
        var accounts = new LocalHubAccounts(root);
        var initial = accounts.Commit(org, hub, new([], [
            new("password-user", true, [], ["l2"], [], "fixture-password-123"),
            new("radius-user", true, [], ["l2"], [], AuthenticationType: "radius")
        ]), 0, product, "fixture", "test");
        var password = accounts.VerifySession(org, hub, "password-user", "fixture-password-123", "l2") ?? throw new Exception("password fixture unavailable");
        var radius = accounts.PrepareRadiusAuthentication(org, hub, "radius-user", "l2")?.Account ?? throw new Exception("radius fixture unavailable");
        byte[] tokenBytes = Encoding.ASCII.GetBytes(new string('F', 64));
        try { using var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")); file.Write(tokenBytes); file.Flush(true); }
        finally { CryptographicOperations.ZeroMemory(tokenBytes); }
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { token = new string('F', 64), organizationId = org, checks = new object[] {
            new { hubId = hub, subjectId = password.SubjectId, layer = 2, sessionEpoch = password.SessionEpoch },
            new { hubId = hub, subjectId = radius.SubjectId, layer = 2, sessionEpoch = radius.SessionEpoch },
            new { hubId = hub, subjectId = "S-1-5-21-1-2-3-1001", layer = 2 }
        }});
        try
        {
            byte[] baseline = await CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null,
                CancellationToken.None, (_, _, _, _) => Task.FromResult(CommercialAdPolicyMembershipCore.Decision.Allowed));
            using (var baselineJson = JsonDocument.Parse(baseline))
                if (!baselineJson.RootElement.GetProperty("available").GetBoolean() ||
                    !baselineJson.RootElement.GetProperty("allowed").EnumerateArray().Select(x => x.GetBoolean()).SequenceEqual([true, true, true]))
                    throw new Exception("valid mixed batch was refused");
            byte[] unavailable = await CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null,
                CancellationToken.None, (_, _, _, _) => Task.FromResult(CommercialAdPolicyMembershipCore.Decision.Unavailable));
            if (!unavailable.AsSpan().SequenceEqual(CommercialDirectoryAuthenticationApi.UnavailableAuthorization()))
                throw new Exception("unavailable directory did not fail closed");
            using (var cancelled = new CancellationTokenSource())
            {
                cancelled.Cancel();
                try
                {
                    await CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null,
                        cancelled.Token, (_, _, _, _) => throw new Exception("cancelled query ran"));
                    throw new Exception("cancelled authorization returned a result");
                }
                catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
            }
            using (var cancelled = new CancellationTokenSource())
            {
                var waitEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                async Task<CommercialAdPolicyMembershipCore.Decision> CancelledWait(string _, string __, string? ___, CancellationToken stop)
                { waitEntered.TrySetResult(); await Task.Delay(Timeout.InfiniteTimeSpan, stop); return CommercialAdPolicyMembershipCore.Decision.Allowed; }
                Task<byte[]> pendingCancellation = CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null, cancelled.Token, CancelledWait);
                await waitEntered.Task.WaitAsync(TimeSpan.FromSeconds(10)); cancelled.Cancel();
                try { await pendingCancellation; throw new Exception("cancelled directory wait returned a result"); }
                catch (OperationCanceledException) when (cancelled.IsCancellationRequested) { }
            }
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int enteredCount = 0;
            async Task<CommercialAdPolicyMembershipCore.Decision> Resolve(string _, string __, string? ___, CancellationToken stop)
            { if (Interlocked.Increment(ref enteredCount) == 2) entered.TrySetResult(); await resume.Task.WaitAsync(stop); return CommercialAdPolicyMembershipCore.Decision.Allowed; }
            Task<byte[]>[] pending = [.. Enumerable.Range(0, 2).Select(_ => CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null, CancellationToken.None, Resolve))];
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            accounts.Commit(org, hub, new([], [
                new("password-user", false, [], ["l2"], []),
                new("radius-user", false, [], ["l2"], [], AuthenticationType: "radius")
            ]), ulong.Parse(initial.Revision), product, "fixture", "revoke during directory check");
            resume.SetResult();
            int resolved = 0;
            foreach (byte[] response in await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(10)))
            {
            using var json = JsonDocument.Parse(response);
            var rootElement = json.RootElement;
            if (rootElement.GetProperty("available").GetBoolean())
            {
                resolved++;
                if (!rootElement.GetProperty("allowed").EnumerateArray().Select(x => x.GetBoolean()).SequenceEqual([false, false, true]))
                    throw new Exception("revoked local Password/RADIUS sessions were authorized after a delayed directory check");
            }
            else if (!response.AsSpan().SequenceEqual(CommercialDirectoryAuthenticationApi.UnavailableAuthorization()))
                throw new Exception("unexpected mixed authorization after delayed directory check: " + textForDiagnostics(rootElement));
            string text = Encoding.UTF8.GetString(response);
            if (text.Contains("fixture-password", StringComparison.Ordinal) || text.Contains(new string('F', 64), StringComparison.Ordinal) ||
                text.Contains("password-user", StringComparison.Ordinal) || text.Contains("radius-user", StringComparison.Ordinal))
                throw new Exception("authorization response disclosed sensitive request data");
            }
            if (resolved == 0) throw new Exception("no concurrent batch completed authorization");
            var reenabled = accounts.Commit(org, hub, new([], [
                new("password-user", true, [], ["l2"], []),
                new("radius-user", true, [], ["l2"], [], AuthenticationType: "radius")
            ]), ulong.Parse(initial.Revision) + 1, product, "fixture", "reenable for provider revision test");
            _ = reenabled;
            var freshPassword = accounts.VerifySession(org, hub, "password-user", "fixture-password-123", "l2") ?? throw new Exception("password reenable failed");
            var freshRadius = accounts.PrepareRadiusAuthentication(org, hub, "radius-user", "l2")?.Account ?? throw new Exception("radius reenable failed");
            byte[] providerBody = JsonSerializer.SerializeToUtf8Bytes(new { token = new string('F', 64), organizationId = org, checks = new object[] {
                new { hubId = hub, subjectId = freshPassword.SubjectId, layer = 2, sessionEpoch = freshPassword.SessionEpoch },
                new { hubId = hub, subjectId = freshRadius.SubjectId, layer = 2, sessionEpoch = freshRadius.SessionEpoch },
                new { hubId = hub, subjectId = "S-1-5-21-1-2-3-1001", layer = 2 }
            }});
            try
            {
                var providerEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var providerResume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                async Task<CommercialAdPolicyMembershipCore.Decision> ProviderWait(string _, string __, string? ___, CancellationToken stop)
                { providerEntered.TrySetResult(); await providerResume.Task.WaitAsync(stop); return CommercialAdPolicyMembershipCore.Decision.Allowed; }
                Task<byte[]> providerPending = CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(providerBody, product, root, null, CancellationToken.None, ProviderWait);
                await providerEntered.Task.WaitAsync(TimeSpan.FromSeconds(10));
                new RadiusHubSettingsStore(root).Commit(product, org, hub, 1,
                    new RadiusHubProvider("localhost", 2083, "fixture-nas-new", new string('a', 64)), "fixture", "provider revision during directory check");
                providerResume.SetResult();
                using var providerResult = JsonDocument.Parse(await providerPending.WaitAsync(TimeSpan.FromSeconds(10)));
                if (!providerResult.RootElement.GetProperty("available").GetBoolean() ||
                    !providerResult.RootElement.GetProperty("allowed").EnumerateArray().Select(x => x.GetBoolean()).SequenceEqual([true, false, true]))
                    throw new Exception("provider revision change did not revoke only the RADIUS session");
            }
            finally { CryptographicOperations.ZeroMemory(providerBody); }
            Console.WriteLine("PASS mixed batch revocation during delayed directory check: Password and RADIUS denied");
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    // All directory decisions in one engine batch must use the same organization source revision.
    internal static async Task RunDirectorySourceBatch(string fixtureParent)
    {
        BrokerScopeIntegration.RequireFixtureParent(fixtureParent);
        string root = Path.Combine(fixtureParent, "ad-batch-" + Guid.NewGuid().ToString("N"));
        const string org = "fixture-org", hub = "fixture-hub", other = "other-org";
        var product = new ConfigurationStore(root);
        product.Commit(ProductConfiguration.Empty with { Organizations = [new(org, "Fixture"), new(other, "Other")],
            Hubs = [new(hub, org)] }, 0, "fixture", "test");
        var directory = new DirectoryAuthenticationStore(root);
        var config = directory.Commit(new(0, org, true, "dc.example.test", 636, "example.test", "DC=example,DC=test"), 0, "fixture", "test");
        var otherConfig = directory.Commit(new(0, other, true, "dc.other.test", 636, "other.test", "DC=other,DC=test"), 0, "fixture", "test");
        using (var file = DirectoryAuthenticationStore.PrivateFile(Path.Combine(root, "engine-authentication.token")))
        { file.Write(Encoding.ASCII.GetBytes(new string('F', 64))); file.Flush(true); }
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { token = new string('F', 64), organizationId = org, checks = new object[] {
            new { hubId = hub, subjectId = "S-1-5-21-1-2-3-1001", layer = 2, requiredGroupSid = "S-1-5-21-1-2-3-1201" },
            new { hubId = hub, subjectId = "S-1-5-21-1-2-3-1002", layer = 2, requiredGroupSid = "S-1-5-21-1-2-3-1201" }
        }});
        async Task<JsonDocument> Check(Func<int, CommercialAdPolicyMembershipCore.Decision> resolve)
        {
            int calls = 0;
            return JsonDocument.Parse(await CommercialDirectoryAuthenticationApi.VerifyAuthorizationRequestCoreAsync(body, product, root, null,
                CancellationToken.None, (_, _, _, _) => Task.FromResult(resolve(++calls))));
        }
        using (var stable = await Check(call => call == 1 ? CommercialAdPolicyMembershipCore.Decision.Allowed : CommercialAdPolicyMembershipCore.Decision.Denied))
            if (!stable.RootElement.GetProperty("available").GetBoolean() ||
                !stable.RootElement.GetProperty("allowed").EnumerateArray().Select(x => x.GetBoolean()).SequenceEqual([true, false]))
                throw new Exception("stable directory batch did not preserve allow and deny");
        using (var unrelated = await Check(call => {
            if (call == 2) otherConfig = directory.Commit(otherConfig with { Host = "dc2.other.test" }, otherConfig.Revision, "fixture", "change unrelated source");
            return CommercialAdPolicyMembershipCore.Decision.Allowed;
        }))
            if (!unrelated.RootElement.GetProperty("available").GetBoolean()) throw new Exception("another organization blocked this source");
        using (var changed = await Check(call => {
            // Change the source before the second simulated resolver reads it:
            // both individual decisions can be valid but come from different sources.
            if (call == 2) config = directory.Commit(config with { Host = "dc2.example.test" }, config.Revision, "fixture", "replace source between lookups");
            return CommercialAdPolicyMembershipCore.Decision.Allowed;
        }))
            if (changed.RootElement.GetProperty("available").GetBoolean())
                throw new Exception("stale AD batch accepted after organization source changed");
        using (var disabled = await Check(call => {
            if (call == 2) config = directory.Commit(config with { Enabled = false }, config.Revision, "fixture", "disable source between lookups");
            return call == 1 ? CommercialAdPolicyMembershipCore.Decision.Allowed : CommercialAdPolicyMembershipCore.Decision.Denied;
        }))
            if (disabled.RootElement.GetProperty("available").GetBoolean())
                throw new Exception("stale first AD decision accepted after source disable");
        Console.WriteLine("PASS AD batch: stable allow/deny, unrelated organization, changed or disabled source refused");
    }

    private static string textForDiagnostics(JsonElement value) =>
        $"available={value.GetProperty("available").GetBoolean()}, count={value.GetProperty("allowed").GetArrayLength()}";
}
