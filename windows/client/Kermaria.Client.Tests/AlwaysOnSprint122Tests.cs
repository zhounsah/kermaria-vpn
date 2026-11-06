using System.IO;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Agent;

internal static class AlwaysOnSprint122Tests
{
    private sealed class VolatileJournal : IAlwaysOnRevisionJournal
    {
        public void Accept(long revision, byte[] documentHash, byte[] keyHash) { }
    }
    // Test double only: it does not prove protected Windows handles, ACLs or a
    // durable external anti-rollback anchor.
    private sealed class Trust(byte[] pin) : IAlwaysOnTrustAuthority
    {
        internal bool SourceAvailable = true, HandlesVerified = true, AncestorsVerified = true, AnchorAvailable = true, Strict, AdvanceFloor;
        internal long Floor = 1, Highest;
        internal int AcceptCalls;
        internal void ChangeAcceptedDocument() => lastDocument = new byte[32];
        internal byte[] Pin = pin.ToArray();
        private byte[]? lastDocument, lastKey;
        public Task<AlwaysOnTrustMaterial?> VerifySourceAsync(SignedAlwaysOnPolicy snapshot, CancellationToken stop)
            => Task.FromResult<AlwaysOnTrustMaterial?>(SourceAvailable && HandlesVerified && AncestorsVerified ? new(Pin.ToArray(), Floor) : null);
        public Task<bool> AcceptRevisionAsync(long revision, byte[] documentHash, byte[] keyHash, CancellationToken stop)
        {
            AcceptCalls++;
            if (!AnchorAvailable || revision < Floor || (Strict && (revision < Highest ||
                (revision == Highest && lastDocument is not null && (!lastDocument.SequenceEqual(documentHash) || !lastKey!.SequenceEqual(keyHash))))))
                return Task.FromResult(false);
            if (Strict && revision > Highest) { Highest = revision; lastDocument = documentHash.ToArray(); lastKey = keyHash.ToArray(); }
            if (AdvanceFloor) Floor = revision;
            return Task.FromResult(true);
        }
    }
    private static Trust? trust;
    private static AlwaysOnSupervisor Supervisor(Platform platform, Challenge challenge) =>
        new(platform, challenge, _ => { }, new VolatileJournal(), trust);
    private sealed class Platform : IAlwaysOnPlatform
    {
        internal SignedAlwaysOnPolicy? Policy;
        internal AlwaysOnIdentity? Identity = new("machine", "machine-1");
        internal AlwaysOnSession Session = AlwaysOnSession.Disconnected;
        internal int Connects, Cleanups;
        internal bool CleanupFails, SessionFails;
        internal TaskCompletionSource? CleanupGate;
        internal CancellationToken CleanupToken;
        public Task<SignedAlwaysOnPolicy?> ReadPolicyAsync(CancellationToken stop) => Task.FromResult(Policy);
        public Task<AlwaysOnIdentity?> ReadIdentityAsync(CancellationToken stop) => Task.FromResult(Identity);
        public Task<AlwaysOnSession> ReadSessionAsync(AlwaysOnPolicy policy, CancellationToken stop) => SessionFails ? throw new TimeoutException("sensitive-test-data") : Task.FromResult(Session);
        public Task RequestConnectAsync(AlwaysOnPolicy policy, CancellationToken stop) { Connects++; return Task.CompletedTask; }
        public Task DisconnectAndReconcileAsync(CancellationToken stop) { Cleanups++; CleanupToken = stop; if (CleanupFails) throw new IOException(); return CleanupGate?.Task ?? Task.CompletedTask; }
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
        // Production policy must not silently fall back to TLS 1.2.
        // Injected test handlers are only used for local cryptographic tests.
        using (var handler = HttpsAlwaysOnChallenge.CreateProductionHandler())
        {
            Check(handler.SslProtocols == SslProtocols.Tls13 &&
                handler.CheckCertificateRevocationList &&
                !handler.AllowAutoRedirect && !handler.UseProxy && !handler.UseCookies);
        }        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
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
        trust = new Trust(SHA256.HashData(good.TrustedSpki));
        // Independently pinned public key; files, ACLs and machine identity are
        // intentionally outside this isolated verification boundary.
        var verifierDirectory = Path.Combine(Path.GetTempPath(), "kvp-policy-verifier-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(verifierDirectory);
        try
        {
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(verifierDirectory, name), AlwaysOnRevisionJournal.Genesis);
            var pin = SHA256.HashData(good.TrustedSpki);
            var verifier = new AlwaysOnPinnedPolicyVerifier(pin, 1, new AlwaysOnRevisionJournal(verifierDirectory, _ => { }));
            Array.Clear(pin); // constructor must retain an independent snapshot
            Check(verifier.VerifyAndRecord(good.Document, good.Signature, good.TrustedSpki, now) == policy);
            void RejectCandidate(SignedAlwaysOnPolicy candidate)
            {
                try { verifier.VerifyAndRecord(candidate.Document, candidate.Signature, candidate.TrustedSpki, now); }
                catch (Exception e) when (e is InvalidDataException or CryptographicException or JsonException) { return; }
                throw new Exception("Candidat invalide accepté");
            }
            var altered = (byte[])good.Document.Clone(); altered[0] ^= 1;
            RejectCandidate(good with { Document = altered });
            RejectCandidate(good with { Signature = new byte[64] });
            using var replacementSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var replacementKey = replacementSigner.ExportSubjectPublicKeyInfo();
            var replacementSignature = replacementSigner.SignData(good.Document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            RejectCandidate(good with { TrustedSpki = replacementKey, Signature = replacementSignature });
            RejectCandidate(Sign(policy with { Revision = 1 }));
            RejectCandidate(Sign(policy with { ProfileId = "different" }));
            RejectCandidate(Sign(policy with { Revision = 3 }) with { Signature = new byte[64] });
            Check(verifier.VerifyAndRecord(good.Document, good.Signature, good.TrustedSpki, now) == policy);
        }
        finally { Directory.Delete(verifierDirectory, true); }

        var audit = new List<string>();
        var missing = new Platform();
        var missingSupervisor = new AlwaysOnSupervisor(missing, new Challenge(), audit.Add, new VolatileJournal(), trust);
        Check(await missingSupervisor.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(await missingSupervisor.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(audit.SequenceEqual(new[] { "policy_unavailable" }) && missing.Connects == 0);
        // A fresh supervisor must observe and audit unavailability again after restart.
        var restarted = new AlwaysOnSupervisor(missing, new Challenge(), audit.Add, new VolatileJournal(), trust);
        Check(await restarted.StepAsync(default) == TimeSpan.FromSeconds(30));
        Check(audit.SequenceEqual(new[] { "policy_unavailable", "policy_unavailable" }) && missing.Connects == 0);
        audit.Clear();
        var badPolicy = new Platform { Policy = good with { Signature = new byte[64] } };
        var invalidPolicy = new AlwaysOnSupervisor(badPolicy, new Challenge(), audit.Add, new VolatileJournal(), trust);
        Check(await invalidPolicy.StepAsync(default) is null && badPolicy.Connects == 0);
        Check(audit.SequenceEqual(new[] { "policy_unconfirmed" }));
        audit.Clear();
        var unknown = new Platform { Policy = good, Session = (AlwaysOnSession)999 };
        Check(await new AlwaysOnSupervisor(unknown, new Challenge(), audit.Add, new VolatileJournal(), trust).StepAsync(default) is null);
        Check(unknown.Connects == 0 && audit.SequenceEqual(new[] { "session_unconfirmed" }));
        audit.Clear();
        unknown = new Platform { Policy = good, SessionFails = true };
        var uncertain = new AlwaysOnSupervisor(unknown, new Challenge(), audit.Add, new VolatileJournal(), trust);
        Check(await uncertain.StepAsync(default) is null && await uncertain.StepAsync(default) is null);
        Check(unknown.Connects == 0 && audit.SequenceEqual(new[] { "session_unconfirmed" }));
        audit.Clear();
        using (var stopping = new CancellationTokenSource())
        {
            var stoppedPlatform = new Platform { Policy = good };
            var stoppedChallenge = new Challenge { OnVerify = stopping.Cancel };
            try { await new AlwaysOnSupervisor(stoppedPlatform, stoppedChallenge, audit.Add, new VolatileJournal(), trust).StepAsync(stopping.Token); throw new Exception("Arrêt ignoré"); }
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
        // A signed envelope alone is never sufficient for auto-connect.
        var noTrust = new Platform { Policy = good };
        Check(await new AlwaysOnSupervisor(noTrust, new Challenge(), _ => { }, new VolatileJournal()).StepAsync(default) is null && noTrust.Connects == 0);
        trust.SourceAvailable = false;
        var noSource = new Platform { Policy = good };
        Check(await Supervisor(noSource, new Challenge()).StepAsync(default) is null && noSource.Connects == 0);
        trust.SourceAvailable = true;
        trust.HandlesVerified = false;
        var noHandles = new Platform { Policy = good };
        Check(await Supervisor(noHandles, new Challenge()).StepAsync(default) is null && noHandles.Connects == 0);
        trust.HandlesVerified = true; trust.AncestorsVerified = false;
        var unsafeAncestor = new Platform { Policy = good };
        Check(await Supervisor(unsafeAncestor, new Challenge()).StepAsync(default) is null && unsafeAncestor.Connects == 0);
        trust.AncestorsVerified = true; trust.Pin = new byte[32];
        var noPin = new Platform { Policy = good };
        Check(await Supervisor(noPin, new Challenge()).StepAsync(default) is null && noPin.Connects == 0);
        trust.Pin = SHA256.HashData(good.TrustedSpki); trust.AnchorAvailable = false;
        var noAnchor = new Platform { Policy = good };
        Check(await Supervisor(noAnchor, new Challenge()).StepAsync(default) is null && noAnchor.Connects == 0);
        trust.AnchorAvailable = true; trust.Floor = 3;
        var rollback = new Platform { Policy = good with { RevisionFloor = 1 } };
        Check(await Supervisor(rollback, new Challenge()).StepAsync(default) is null && rollback.Connects == 0);
        trust.Floor = 1;
        var sourceChanged = new Platform { Policy = good };
        var change = new Challenge { OnVerify = () => sourceChanged.Policy = Sign(policy with { Revision = 3 }) };
        Check(await Supervisor(sourceChanged, change).StepAsync(default) is null && sourceChanged.Connects == 0);
        var sourceLost = new Platform { Policy = good };
        change = new Challenge { OnVerify = () => trust.SourceAvailable = false };
        Check(await Supervisor(sourceLost, change).StepAsync(default) is null && sourceLost.Connects == 0);
        trust.SourceAvailable = true;
        var anchorLost = new Platform { Policy = good };
        change = new Challenge { OnVerify = () => trust.AnchorAvailable = false };
        Check(await Supervisor(anchorLost, change).StepAsync(default) is null && anchorLost.Connects == 0);
        trust.AnchorAvailable = true;
        var forgedFloor = new Platform { Policy = good with { RevisionFloor = long.MaxValue } };
        Check(await Supervisor(forgedFloor, new Challenge()).StepAsync(default) != null && forgedFloor.Connects == 1);
        var identityChanged = new Platform { Policy = good };
        change = new Challenge { OnVerify = () => identityChanged.Identity = new("machine", "other") };
        Check(await Supervisor(identityChanged, change).StepAsync(default) is null && identityChanged.Connects == 0);
        var concurrent = new Platform { Policy = good };
        change = new Challenge { OnVerify = () => concurrent.Session = AlwaysOnSession.Connecting };
        Check(await Supervisor(concurrent, change).StepAsync(default) != null && concurrent.Connects == 0);
        var quarantinedDuringChallenge = new Platform { Policy = good };
        change = new Challenge { OnVerify = () => quarantinedDuringChallenge.Session = AlwaysOnSession.Quarantine };
        Check(await Supervisor(quarantinedDuringChallenge, change).StepAsync(default) is null && quarantinedDuringChallenge.Connects == 0);
        using (var attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            var attackerKey = attacker.ExportSubjectPublicKeyInfo();
            var selfSigned = good with { TrustedSpki = attackerKey, Signature = attacker.SignData(good.Document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) };
            var wrongSigner = new Platform { Policy = selfSigned };
            Check(await Supervisor(wrongSigner, new Challenge()).StepAsync(default) is null && wrongSigner.Connects == 0);
        }
        var snapshotMutable = Sign(policy);
        var alteredSource = new Platform { Policy = snapshotMutable };
        change = new Challenge { OnVerify = () => snapshotMutable.Document[0] ^= 1 };
        Check(await Supervisor(alteredSource, change).StepAsync(default) is null && alteredSource.Connects == 0);
        // A durable authority legitimately advances its floor when accepting
        // the first revision; the second source read must allow that advance.
        var advancing = new Trust(SHA256.HashData(good.TrustedSpki)) { Floor = 2, Strict = true, AdvanceFloor = true };
        var advancingPlatform = new Platform { Policy = Sign(policy with { Revision = 3 }) };
        Check(await new AlwaysOnSupervisor(advancingPlatform, new Challenge(), _ => { }, new VolatileJournal(), advancing).StepAsync(default) != null &&
            advancingPlatform.Connects == 1 && advancing.Floor == 3 && advancing.AcceptCalls == 2);
        var regressing = new Trust(SHA256.HashData(good.TrustedSpki)) { Floor = 2, Strict = true, AdvanceFloor = true };
        var regressingPlatform = new Platform { Policy = Sign(policy with { Revision = 3 }) };
        change = new Challenge { OnVerify = () => regressing.Floor = 1 };
        Check(await new AlwaysOnSupervisor(regressingPlatform, change, _ => { }, new VolatileJournal(), regressing).StepAsync(default) is null &&
            regressingPlatform.Connects == 0 && regressing.AcceptCalls == 1);
        var concurrentAdvance = new Trust(SHA256.HashData(good.TrustedSpki)) { Floor = 2, Strict = true, AdvanceFloor = true };
        var concurrentAdvancePlatform = new Platform { Policy = Sign(policy with { Revision = 3 }) };
        change = new Challenge { OnVerify = () => concurrentAdvance.Floor = 4 };
        Check(await new AlwaysOnSupervisor(concurrentAdvancePlatform, change, _ => { }, new VolatileJournal(), concurrentAdvance).StepAsync(default) is null &&
            concurrentAdvancePlatform.Connects == 0 && concurrentAdvance.AcceptCalls == 1);
        var concurrentHash = new Trust(SHA256.HashData(good.TrustedSpki)) { Floor = 2, Strict = true, AdvanceFloor = true };
        var concurrentHashPlatform = new Platform { Policy = Sign(policy with { Revision = 3 }) };
        change = new Challenge { OnVerify = concurrentHash.ChangeAcceptedDocument };
        Check(await new AlwaysOnSupervisor(concurrentHashPlatform, change, _ => { }, new VolatileJournal(), concurrentHash).StepAsync(default) is null &&
            concurrentHashPlatform.Connects == 0 && concurrentHash.AcceptCalls == 2);
        var durableDouble = new Trust(SHA256.HashData(good.TrustedSpki)) { Strict = true };
        var anchored = new Platform { Policy = Sign(policy with { Revision = 3 }) };
        Check(await new AlwaysOnSupervisor(anchored, new Challenge(), _ => { }, new VolatileJournal(), durableDouble).StepAsync(default) != null && anchored.Connects == 1);
        anchored = new Platform { Policy = good };
        Check(await new AlwaysOnSupervisor(anchored, new Challenge(), _ => { }, new VolatileJournal(), durableDouble).StepAsync(default) is null && anchored.Connects == 0);
        var managedTrustLoss = new Platform { Policy = good };
        var managedSupervisor = Supervisor(managedTrustLoss, new Challenge());
        Check(await managedSupervisor.StepAsync(default) != null && managedTrustLoss.Connects == 1);
        trust.SourceAvailable = false;
        Check(await managedSupervisor.StepAsync(default) is null && managedTrustLoss.Cleanups == 1);
        trust.SourceAvailable = true;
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
        try { await new AlwaysOnSupervisor(new UnavailableAlwaysOnPlatform(), new Challenge(), _ => { }, new VolatileJournal(), trust).RunAsync(cancel.Token); }
        catch (OperationCanceledException) { }
        // A non-cooperative cleanup must not hold the retry or hard-failure
        // path indefinitely, and no second cleanup or connection may race it.
        foreach (bool transient in new[] { true, false })
        {
            var hanging = new Platform { Policy = good, CleanupGate = new(TaskCreationOptions.RunContinuationsAsynchronously) };
            var failingChallenge = new Challenge();
            var events = new List<string>();
            var bounded = new AlwaysOnSupervisor(hanging, failingChallenge, events.Add, new VolatileJournal(), trust, TimeSpan.FromMilliseconds(75));
            Check(await bounded.StepAsync(default) != null && hanging.Connects == 1);
            if (transient) failingChallenge.Offline = true; else failingChallenge.Result = false;
            Check(await bounded.StepAsync(default).WaitAsync(TimeSpan.FromSeconds(2)) is null);
            Check(hanging.CleanupToken.IsCancellationRequested && hanging.Cleanups == 1 && events.Contains("cleanup_unconfirmed"));
            hanging.CleanupGate.SetResult();
            Check(await bounded.StepAsync(default) is null && hanging.Connects == 1 && hanging.Cleanups == 1);
        }
        // Cancellation during teardown must not initiate a concurrent teardown
        // in the RunAsync finally block, even if the provider ignores its token.
        {
            var hanging = new Platform { Policy = good, CleanupGate = new(TaskCreationOptions.RunContinuationsAsynchronously) };
            var failingChallenge = new Challenge();
            var events = new List<string>();
            var bounded = new AlwaysOnSupervisor(hanging, failingChallenge, events.Add, new VolatileJournal(), trust, TimeSpan.FromSeconds(1));
            Check(await bounded.StepAsync(default) != null);
            failingChallenge.Offline = true;
            using var stopping = new CancellationTokenSource();
            var pending = bounded.StepAsync(stopping.Token);
            Check(hanging.Cleanups == 1);
            stopping.Cancel();
            try { await pending.WaitAsync(TimeSpan.FromSeconds(2)); throw new Exception("Annulation ignorée"); }
            catch (OperationCanceledException) { }
            await bounded.RunAsync(stopping.Token);
            Check(hanging.Cleanups == 1 && hanging.Connects == 1 && events.Contains("cleanup_unconfirmed"));
            hanging.CleanupGate.SetResult();
            Check(await bounded.StepAsync(default) is null);
        }
        var dir = Path.Combine(Path.GetTempPath(), "kvp-always-on-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var journal = new AlwaysOnRevisionJournal(dir, _ => { });
            // Construction does no I/O; an absent journal blocks only a supplied policy.
            p = new Platform();
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) != null);
            p.Policy = good;
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis);
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            // A fresh supervisor accepts exactly the same signed policy after restart.
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            var snapshot = File.ReadAllBytes(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[0]));
            p.Policy = Sign(policy with { Revision = 3 });
            Check(await svc.StepAsync(default) != null);
            // Restart rejects lower revision and same revision with changed bytes.
            p = new Platform { Policy = good };
            audit.Clear();
            svc = new AlwaysOnSupervisor(p, new Challenge(), audit.Add, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            Check(audit.SequenceEqual(new[] { "revision_unconfirmed" }));
            p = new Platform { Policy = Sign(policy with { Revision = 3, ProfileId = "changed" }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            var sameDocument = Sign(policy with { Revision = 3 });
            var otherKeyPolicy = sameDocument with { TrustedSpki = other.ExportSubjectPublicKeyInfo(),
                Signature = other.SignData(sameDocument.Document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation) };
            p = new Platform { Policy = otherKeyPolicy };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            // An invalid signature must not advance the floor.
            p = new Platform { Policy = Sign(policy with { Revision = 4 }) with { Signature = new byte[64] } };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            p = new Platform { Policy = Sign(policy with { Revision = 3 }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            // A one-sided rollback during a managed session triggers cleanup.
            File.WriteAllBytes(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[0]), snapshot);
            Check(await svc.StepAsync(default) is null && p.Cleanups == 1);
            p = new Platform { Policy = Sign(policy with { Revision = 4 }) };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            // Corrupt matching journals and exclusive access are both refused.
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis + "3 incomplete\n");
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
            foreach (var name in AlwaysOnRevisionJournal.FileNames)
                File.WriteAllText(Path.Combine(dir, name), AlwaysOnRevisionJournal.Genesis);
            using (var locked = new FileStream(Path.Combine(dir, AlwaysOnRevisionJournal.FileNames[1]), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                p = new Platform { Policy = good };
                svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
                Check(await svc.StepAsync(default) is null && p.Connects == 0);
            }
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, journal, trust);
            Check(await svc.StepAsync(default) != null && p.Connects == 1);
            var untrustedJournal = new AlwaysOnRevisionJournal(dir, _ => throw new UnauthorizedAccessException());
            p = new Platform { Policy = good };
            svc = new AlwaysOnSupervisor(p, new Challenge(), _ => { }, untrustedJournal, trust);
            Check(await svc.StepAsync(default) is null && p.Connects == 0);
        }
        finally { Directory.Delete(dir, recursive: true); }
        Console.WriteLine("Sprint 12.2 : signature, identités et superviseur sur doubles OK");
    }
}
