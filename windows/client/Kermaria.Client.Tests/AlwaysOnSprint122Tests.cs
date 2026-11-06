using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Agent;

internal static class AlwaysOnSprint122Tests
{
    private sealed class VolatileJournal : IAlwaysOnRevisionJournal
    {
        public void Accept(long revision, byte[] documentHash, byte[] keyHash) { }
    }
    private static AlwaysOnSupervisor Supervisor(Platform platform, Challenge challenge) =>
        new(platform, challenge, _ => { }, new VolatileJournal());
    private sealed class Platform : IAlwaysOnPlatform
    {
        internal SignedAlwaysOnPolicy? Policy;
        internal AlwaysOnIdentity? Identity = new("machine", "machine-1");
        internal AlwaysOnSession Session = AlwaysOnSession.Disconnected;
        internal int Connects, Cleanups;
        internal bool CleanupFails, SessionFails;
        public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => Task.FromResult(Policy);
        public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => Task.FromResult(Identity);
        public Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop) => SessionFails ? throw new TimeoutException("sensitive-test-data") : Task.FromResult(Session);
        public Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop) { Connects++; return Task.CompletedTask; }
        public Task DisconnectAndReconcileAsync(CancellationToken stop) { Cleanups++; if (CleanupFails) throw new IOException(); return Task.CompletedTask; }
    }
    private sealed class Challenge : IAlwaysOnChallenge
    {
        internal bool Result = true, Offline;
        internal Action? OnVerify;
        public Task<bool> VerifyAsync(AlwaysOnPolicy policy, byte[] trustedSpki, CancellationToken stop)
        { if (Offline) throw new HttpRequestException(); OnVerify?.Invoke(); return Task.FromResult(Result); }
    }
    private sealed class ChallengeHandler(ECDsa key, string endpoint, bool bad = false) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken stop)
        {
            var nonce = await request.Content!.ReadAsStringAsync(stop);
            Check(nonce.Length == 64 && request.RequestUri == new Uri(new Uri(endpoint), "always-on/v1/challenge"));
            var signedNonce = bad ? new string('0', 64) : nonce;
            var signature = key.SignData(HttpsAlwaysOnChallenge.Transcript(endpoint, signedNonce), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new ByteArrayContent(signature) };
        }
    }
    private static void Check(bool value) { if (!value) throw new Exception("Test superviseur 12.2 échoué"); }
    internal static async Task RunAsync()
    {
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var now = DateTimeOffset.UtcNow;
        var policy = new AlwaysOnPolicy(1, 2, "machine", "machine-1", "profile-1", "https://vpn.example:8443/", now.AddMinutes(-1), now.AddMinutes(5));
        SignedAlwaysOnPolicy Sign(AlwaysOnPolicy p, long floor = 1)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(p);
            return new(bytes, signing.SignData(bytes, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation), signing.ExportSubjectPublicKeyInfo(), floor);
        }
        void Reject(SignedAlwaysOnPolicy p)
        { try { AlwaysOnPolicyVerifier.Verify(p, now); } catch (Exception e) when (e is InvalidDataException or CryptographicException or JsonException) { return; } throw new Exception("Politique invalide acceptée"); }
        var good = Sign(policy);
        var audit = new List<string>();
        var missing = new Platform();
        var missingSupervisor = new AlwaysOnSupervisor(missing, new Challenge(), audit.Add, new VolatileJournal());
        Check(await missingSupervisor.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(await missingSupervisor.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(audit.SequenceEqual(new[] { "policy_unavailable" }) && missing.Connects == 0);
        // A fresh supervisor must observe and audit unavailability again after restart.
        var restarted = new AlwaysOnSupervisor(missing, new Challenge(), audit.Add, new VolatileJournal());
        Check(await restarted.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(audit.SequenceEqual(new[] { "policy_unavailable", "policy_unavailable" }) && missing.Connects == 0);
        audit.Clear();
        var badPolicy = new Platform { Policy = good with { Signature = new byte[64] } };
        var invalidPolicy = new AlwaysOnSupervisor(badPolicy, new Challenge(), audit.Add, new VolatileJournal());
        Check(await invalidPolicy.StepAsync(default) is null && badPolicy.Connects == 0);
        Check(audit.SequenceEqual(new[] { "policy_unconfirmed" }));
        audit.Clear();
        var unknown = new Platform { Policy = good, Session = (AlwaysOnSession)999 };
        Check(await new AlwaysOnSupervisor(unknown, new Challenge(), audit.Add, new VolatileJournal()).StepAsync(default) is null);
        Check(unknown.Connects == 0 && audit.SequenceEqual(new[] { "session_unconfirmed" }));
        audit.Clear();
        unknown = new Platform { Policy = good, SessionFails = true };
        var uncertain = new AlwaysOnSupervisor(unknown, new Challenge(), audit.Add, new VolatileJournal());
        Check(await uncertain.StepAsync(default) is null && await uncertain.StepAsync(default) is null);
        Check(unknown.Connects == 0 && audit.SequenceEqual(new[] { "session_unconfirmed" }));
        audit.Clear();
        using (var stopping = new CancellationTokenSource())
        {
            var stoppedPlatform = new Platform { Policy = good };
            var stoppedChallenge = new Challenge { OnVerify = stopping.Cancel };
            try { await new AlwaysOnSupervisor(stoppedPlatform, stoppedChallenge, audit.Add, new VolatileJournal()).StepAsync(stopping.Token); throw new Exception("Arrêt ignoré"); }
            catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
            Check(stoppedPlatform.Connects == 0 && audit.SequenceEqual(new[] { "service_stopping" }));
        }
        Check(AlwaysOnPolicyVerifier.Verify(good, now) == policy);
        var corrupt = good.Document.ToArray(); corrupt[^2] ^= 1;
        Reject(good with { Document = corrupt });
        Reject(good with { Signature = new byte[64] });
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Reject(good with { TrustedSpki = other.ExportSubjectPublicKeyInfo() });
        Reject(Sign(policy with { Expires = now.AddSeconds(-1) }));
        Reject(Sign(policy with { NotBefore = now.AddSeconds(5) }));
        Reject(Sign(policy, 3));
        Reject(Sign(policy with { Endpoint = "http://vpn.example:8443/" }));
        Reject(Sign(policy with { Endpoint = "https://user@vpn.example:8443/" }));
        Reject(Sign(policy with { Mode = "other" }));
        var duplicate = System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8.GetString(good.Document).Replace("\"Version\":1", "\"Version\":1,\"Version\":1"));
        Reject(good with { Document = duplicate, Signature = signing.SignData(duplicate, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) });
        var challengeHttp = new HttpsAlwaysOnChallenge(() => new ChallengeHandler(signing, policy.Endpoint));
        Check(await challengeHttp.VerifyAsync(policy, good.TrustedSpki, default));
        var wrongNonce = new HttpsAlwaysOnChallenge(() => new ChallengeHandler(signing, policy.Endpoint, true));
        Check(!await wrongNonce.VerifyAsync(policy, good.TrustedSpki, default));
        Check(!await challengeHttp.VerifyAsync(policy, other.ExportSubjectPublicKeyInfo(), default));
        var p = new Platform { Policy = good }; var c = new Challenge(); var svc = Supervisor(p, c);
        Check(await svc.StepAsync(default) != null && p.Connects == 1);
        p.Session = AlwaysOnSession.Connecting;
        Check(await svc.StepAsync(default) != null && p.Connects == 1); // accepted is not Connected
        c.Result = false;
        Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
        c.Result = true;
        Check(await svc.StepAsync(default) is null && p.Connects == 1); // failure latches
        p = new Platform { Policy = Sign(policy with { Mode = "user", Identity = "S-1-5-21-123" }), Identity = new("user", "S-1-5-21-123") };
        c = new Challenge(); svc = Supervisor(p, c);
        Check(await svc.StepAsync(default) != null && p.Connects == 1);
        p.Identity = new("user", "S-1-5-21-456");
        Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
        p = new Platform { Policy = good }; c = new Challenge(); svc = Supervisor(p, c);
        await svc.StepAsync(default); c.Offline = true;
        Check(await svc.StepAsync(default) != null && p.Cleanups == 1);
        p = new Platform { Policy = good, CleanupFails = true }; c = new Challenge(); svc = Supervisor(p, c);
        await svc.StepAsync(default); c.Offline = true;
        Check(await svc.StepAsync(default) is null && await svc.StepAsync(default) is null);
        p = new Platform { Policy = good }; c = new Challenge(); svc = Supervisor(p, c);
        await svc.StepAsync(default); p.Policy = Sign(policy with { ProfileId = "changed" });
        Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
        p = new Platform { Policy = good }; svc = Supervisor(p, new Challenge());
        await svc.StepAsync(default); p.Policy = null;
        Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
        p = new Platform { Policy = good }; svc = Supervisor(p, new Challenge());
        await svc.StepAsync(default); p.Policy = Sign(policy with { Revision = 1 });
        Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
        p = new Platform { Policy = good, Session = AlwaysOnSession.Quarantine }; svc = Supervisor(p, new Challenge());
        Check(await svc.StepAsync(default) is null && p.Connects == 0);
        using var cancel = new CancellationTokenSource(); cancel.Cancel();
        try { await new AlwaysOnSupervisor(new UnavailableAlwaysOnPlatform(), new Challenge(), _ => { }, new VolatileJournal()).RunAsync(cancel.Token); }
        catch (OperationCanceledException) { }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-always-on-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var journal = new AlwaysOnRevisionJournal(dir, _ => { });
            // Construction does no I/O; an absent journal blocks only a supplied policy.
            p = new Platform();
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) != null);
            p.Policy = good;
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis);
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            // A fresh supervisor accepts exactly the same signed policy after restart.
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            var snapshot = File.ReadAllBytes(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[0]));
            p.Policy = Sign(policy with { Revision = 3 });
            Check(await svc.StepAsync(default) != null);
            // Restart rejects lower revision and same revision with changed bytes.
            p = new Platform { Policy = good };
            audit.Clear();
            svc = new AlwaysOnSupervisor(p, new Challenge(), audit.Add, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            Check(audit.SequenceEqual(new[] { "revision_unconfirmed" }));
            p = new Platform { Policy = Sign(policy with { Revision = 3, ProfileId = "changed" }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            var sameDocument = Sign(policy with { Revision = 3 });
            var otherKeyPolicy = sameDocument with { TrustedSpki = other.ExportSubjectPublicKeyInfo(),
                Signature = other.SignData(sameDocument.Document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) };
            p = new Platform { Policy = otherKeyPolicy };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            // An invalid signature must not advance the floor.
            p = new Platform { Policy = Sign(policy with { Revision = 4 }) with { Signature = new byte[64] } };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            p = new Platform { Policy = Sign(policy with { Revision = 3 }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            // A one-sided rollback during a managed session triggers cleanup.
            File.WriteAllBytes(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[0]), snapshot);
            Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
            p = new Platform { Policy = Sign(policy with { Revision = 4 }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            // Corrupt matching journals and exclusive access are both refused.
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis + "3 incomplete\n");
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis);
            using (var locked = new FileStream(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[1]), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                p = new Platform { Policy = good };
                svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
                Check(await svc.StepAsync(default) is null && p.Connects == 0);
            }
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            var untrustedJournal = new AlwaysOnRevisionJournal(dir, _ => throw new UnauthorizedAccessException());
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, untrustedJournal);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
        }
        finally { Directory.Delete(dir, recursive: true); }
        Console.WriteLine("Sprint 12.2 : signature, identités et superviseur sur doubles OK");
    }
}
