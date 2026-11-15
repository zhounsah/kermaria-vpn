using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using Kermaria.Agent;

// LAB_ONLY. Cycle de renouvellement du bail noyau, vu du client seul : aucun
// pilote, aucun IOCTL reel. Le noyau n'accepte KVR1 que si l'echeance obtenue
// est strictement posterieure a l'actuelle et traite tout refus comme terminal.
// Ces controles verifient que le client applique la meme condition avant
// d'appeler, qu'il ne laisse plus le bail expirer en silence, et que chaque
// decision est journalisee sans nonce ni echeance noyau absolue.
internal static class SessionLeaseRenewalLabTests
{
    private static readonly byte[] Id = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
    private static readonly byte[] Mac = [2, 0, 0, 0, 0, 1];

    private sealed class Control : ISessionControlLab
    {
        internal int Renewals;
        internal int FailRenewalAt;
        internal int FailNativeCode;
        private ulong deadline = 1_000_000;
        public void VerifyCapabilities() { }
        public DriverIdentityLab QueryIdentity(ulong luid) => Identity();
        public DriverIdentityLab BindIdentity(ulong luid) => Identity();
        public void ActivateLease(SessionLeaseProtocolLab proposal, ulong ttl)
        {
            _ = proposal.BeginActivate(ttl);
            deadline += ttl;
            proposal.AcceptResponse(Response(deadline));
        }
        public void RenewLease(SessionLeaseProtocolLab proposal, ulong ttl)
        {
            if (++Renewals == FailRenewalAt)
                throw new IOException("IOCTL refuse", new Win32Exception(FailNativeCode, "refuse"));
            _ = proposal.BeginRenew(ttl);
            // Le noyau pose « maintenant + ttl ». Ici l'echeance progresse du
            // meme TTL : seule sa progression est observable par l'appelant.
            deadline += ttl;
            proposal.AcceptResponse(Response(deadline));
        }
        public void RevokeLease(SessionLeaseProtocolLab proposal) => _ = proposal.Revoke();
        public void Dispose() { }
        private static byte[] Response(ulong value)
        {
            var response = new byte[16];
            "KVR0\u0001\0\0\0"u8.CopyTo(response);
            BinaryPrimitives.WriteUInt64LittleEndian(response.AsSpan(8), value);
            return response;
        }
    }

    private static DriverIdentityLab Identity() => new(42, 5, Id, Mac);
    private static AuthorizedSessionProfileLab Profile() => new(42, Id, Mac, "org-a", "hub-a");
    private static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }

    private static (Control Control, SessionLeaseProtocolLab Lease, List<string> Reports) Activated(ulong ttl)
    {
        var control = new Control();
        var lease = SessionLeaseProtocolLab.PrepareAfterAdmission(Profile(), Identity());
        control.ActivateLease(lease, ttl);
        return (control, lease, []);
    }

    private static async Task<Exception> Run(Control control, SessionLeaseProtocolLab lease, TimeSpan interval,
        Func<ulong> leaseTtl, List<string> reports)
    {
        try
        {
            await SessionOrchestratorLab.RenewUntilStoppedAsync(control, lease, interval,
                CancellationToken.None, leaseTtl, reports.Add);
        }
        catch (Exception error) { return error; }
        throw new Exception("La boucle de renouvellement n'a pas rendu la main");
    }

    internal static async Task RunAsync()
    {
        // 1. TTL constant : renouvellement nominal, gain noyau observe.
        var nominal = Activated(SessionLeaseProtocolLab.MaximumTtl);
        using var nominalStop = new CancellationTokenSource();
        var nominalRun = SessionOrchestratorLab.RenewUntilStoppedAsync(nominal.Control, nominal.Lease,
            TimeSpan.FromMilliseconds(60), nominalStop.Token,
            () => SessionLeaseProtocolLab.MaximumTtl, nominal.Reports.Add);
        while (nominal.Control.Renewals == 0) await Task.Delay(20);
        nominalStop.Cancel();
        try { await nominalRun; } catch (OperationCanceledException) { }
        Check(nominal.Reports.Any(r => r.StartsWith("lease_renew_attempt n=1 ", StringComparison.Ordinal)),
            "tentative de renouvellement non journalisee");
        Check(nominal.Reports.Any(r => r.StartsWith("lease_renew_ok n=1 ", StringComparison.Ordinal) &&
            r.Contains("granted_gain_ms=30000", StringComparison.Ordinal)),
            "gain noyau du renouvellement non journalise");

        // 2. TTL borne par l'admission mais encore prolongeant : renouvele.
        //    L'ancienne implementation sautait tout TTL inferieur au maximum,
        //    laissant le bail expirer alors que l'admission restait valide.
        var capped = Activated(SessionLeaseProtocolLab.MaximumTtl);
        ulong stillExtends = SessionLeaseProtocolLab.MaximumTtl - 1_000_000; // 29,9 s
        using var cappedStop = new CancellationTokenSource();
        var cappedRun = SessionOrchestratorLab.RenewUntilStoppedAsync(capped.Control, capped.Lease,
            TimeSpan.FromMilliseconds(200), cappedStop.Token, () => stillExtends, capped.Reports.Add);
        while (capped.Control.Renewals == 0 && !cappedRun.IsCompleted) await Task.Delay(20);
        cappedStop.Cancel();
        try { await cappedRun; } catch (OperationCanceledException) { }
        Check(capped.Control.Renewals >= 1, "TTL borne mais prolongeant non renouvele");
        Check(!capped.Reports.Any(r => r.StartsWith("lease_renew_skipped", StringComparison.Ordinal)),
            "renouvellement prolongeant saute a tort");

        // 3. TTL ne prolongeant plus : la session se ferme d'elle-meme avant
        //    l'echeance du bail, sans attendre le refus opaque d'un IOCTL.
        var stuck = Activated(2 * SessionLeaseProtocolLab.MinimumTtl); // bail de 2 s
        var watch = Stopwatch.StartNew();
        var stuckError = await Run(stuck.Control, stuck.Lease, TimeSpan.FromMilliseconds(100),
            () => SessionLeaseProtocolLab.MinimumTtl, stuck.Reports);
        watch.Stop();
        Check(stuckError is IOException, "fermeture non typee pour un bail non prolongeable");
        Check(stuck.Control.Renewals == 0, "KVR1 emis alors qu'il ne pouvait pas prolonger");
        Check(stuck.Reports.Any(r => r.StartsWith("lease_renew_skipped n=1 reason=no_extension ", StringComparison.Ordinal)),
            "saut de renouvellement non journalise");
        Check(stuck.Reports.Any(r => r.StartsWith("lease_not_extendable n=1 ", StringComparison.Ordinal)),
            "fermeture deterministe non journalisee");
        Check(watch.Elapsed < TimeSpan.FromSeconds(2), "fermeture apres l'echeance du bail");

        // 4. Bail deja echu localement : constat explicite, pas un IOCTL de plus.
        var lapsed = Activated(SessionLeaseProtocolLab.MinimumTtl); // bail de 1 s
        var lapsedError = await Run(lapsed.Control, lapsed.Lease, TimeSpan.FromMilliseconds(1200),
            () => SessionLeaseProtocolLab.MaximumTtl, lapsed.Reports);
        Check(lapsedError is IOException && lapsed.Control.Renewals == 0, "bail echu renouvele ou mal signale");
        Check(lapsed.Reports.Any(r => r.StartsWith("lease_expired_locally n=1 ", StringComparison.Ordinal)),
            "expiration locale du bail non journalisee");

        // 5. Refus de KVR1 : code win32 exact conserve, mesures jointes.
        var denied = Activated(SessionLeaseProtocolLab.MaximumTtl);
        denied.Control.FailRenewalAt = 1; denied.Control.FailNativeCode = 5;
        var deniedError = await Run(denied.Control, denied.Lease, TimeSpan.FromMilliseconds(60),
            () => SessionLeaseProtocolLab.MaximumTtl, denied.Reports);
        Check(deniedError is IOException, "refus de KVR1 non propage");
        Check(denied.Reports.Any(r => r.StartsWith("lease_renew_failed n=1 ", StringComparison.Ordinal) &&
            r.EndsWith("error_kind=win32 native_code=5", StringComparison.Ordinal)),
            "code d'erreur de KVR1 non journalise");

        // 6. Aucun secret dans le journal : vocabulaire borne, pas de nonce.
        var lines = nominal.Reports.Concat(capped.Reports).Concat(stuck.Reports)
            .Concat(lapsed.Reports).Concat(denied.Reports).ToArray();
        const string Allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_ =-";
        foreach (var line in lines)
            Check(line.Length <= 160 && line.All(Allowed.Contains) &&
                  line.StartsWith("lease_", StringComparison.Ordinal),
                  "ligne de journal hors vocabulaire : " + line);

        Console.WriteLine("OK: bail noyau LAB_ONLY — renouvellement borne, fermeture deterministe, " +
            "expiration locale, code de refus KVR1 et journal sans secret (sans pilote)");
    }
}
