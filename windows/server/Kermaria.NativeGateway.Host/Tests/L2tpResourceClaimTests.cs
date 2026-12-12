using System.Collections.Concurrent;
using System.Net;
using Kermaria.NativeGateway.Host;

internal static class L2tpResourceClaimTests
{
    internal static int Run()
    {
        int checks = 0;
        void Check(bool ok, string description) { if (!ok) throw new Exception(description); checks++; }
        void Refuse(Action action, string description)
        {
            try { action(); } catch (Exception e) when (e is UnauthorizedAccessException or ArgumentException or IOException) { checks++; return; }
            throw new Exception(description);
        }
        static IPAddress Ip(string value) => IPAddress.Parse(value);
        var claims = new WindowsL2tpResourceClaims();
        var aId = Guid.NewGuid(); var bId = Guid.NewGuid(); var aAdapter = Guid.NewGuid(); var bAdapter = Guid.NewGuid();
        var a = claims.Reserve(aId, "adapter A", aAdapter, Ip("10.8.0.1"), Ip("10.8.0.2"));
        var b = claims.Reserve(bId, "adapter B", bAdapter, Ip("10.8.0.5"), Ip("10.8.0.6"));
        Check(a.LeaseId != b.LeaseId && a.AdapterId != b.AdapterId && a.PeerAddress != b.PeerAddress,
            "independent lease, adapter and address claims");
        Refuse(() => claims.Reserve(aId, "other", Guid.NewGuid(), Ip("10.8.1.1"), Ip("10.8.1.2")), "duplicate lease refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "ADAPTER a", Guid.NewGuid(), Ip("10.8.1.1"), Ip("10.8.1.2")), "duplicate name refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "other", aAdapter, Ip("10.8.1.1"), Ip("10.8.1.2")), "duplicate GUID refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "other", Guid.NewGuid(), Ip("10.8.0.1"), Ip("10.8.1.2")), "duplicate local address refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "other", Guid.NewGuid(), Ip("10.8.1.1"), Ip("10.8.0.2")), "duplicate peer address refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "other", Guid.NewGuid(), Ip("10.8.0.2"), Ip("10.8.1.2")), "crossed address refused");
        Refuse(() => claims.ReleaseAfterVerification(new(aId, "adapter A", aAdapter, "10.8.0.1", "10.8.0.2"), () => { }),
            "a forged handle cannot release the owned resources");
        Refuse(() => claims.ReleaseAfterVerification(a, () => throw new IOException("fixture cleanup failed")),
            "unconfirmed cleanup is refused");
        Refuse(() => claims.Reserve(Guid.NewGuid(), "adapter A", Guid.NewGuid(), Ip("10.8.2.1"), Ip("10.8.2.2")),
            "failed cleanup retains the first claim");
        claims.ReleaseAfterVerification(a, () => { });
        var replacement = claims.Reserve(Guid.NewGuid(), "adapter A", aAdapter, Ip("10.8.0.1"), Ip("10.8.0.2"));
        Refuse(() => claims.Reserve(Guid.NewGuid(), "adapter B", Guid.NewGuid(), Ip("10.8.3.1"), Ip("10.8.3.2")),
            "releasing first claim leaves second reserved");
        claims.ReleaseAfterVerification(b, () => { });
        claims.ReleaseAfterVerification(replacement, () => { });
        var contested = new WindowsL2tpResourceClaims();
        var winners = new ConcurrentBag<WindowsL2tpResourceClaims.Claim>();
        Parallel.For(0, 16, _ =>
        {
            try { winners.Add(contested.Reserve(Guid.NewGuid(), "same", Guid.NewGuid(), Ip("10.9.0.1"), Ip("10.9.0.2"))); }
            catch (UnauthorizedAccessException) { }
        });
        Check(winners.Count == 1, "concurrent reservation has exactly one owner");
        return checks;
    }
}
