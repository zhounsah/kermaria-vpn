using System.Net;
using Kermaria.Agent;

var io = new FakeIo();
using (var control = new DriverControlLab(io))
{
    control.VerifyCapabilities(); control.RequireReadinessCapability();
    io.Mode = 1;
    Expect<InvalidDataException>(control.VerifyCapabilities);
    Expect<NotSupportedException>(control.RequireReadinessCapability);
    io.Mode = 0; control.VerifyCapabilities(); control.RequireReadinessCapability();
    io.Mode = 2;
    Expect<IOException>(control.VerifyCapabilities);
    Expect<NotSupportedException>(control.RequireReadinessCapability);
    io.Mode = 3; control.VerifyCapabilities();
    Expect<NotSupportedException>(control.RequireReadinessCapability);
}
var io2 = new FakeIo { Mode = 3 };
var profile = new AuthorizedSessionProfileLab(42, Enumerable.Range(1,16).Select(i => (byte)i).ToArray(), [2,0,0,0,0,1], "org-a", "hub-a");
var options = new QuicTransportOptionsLab(new(IPAddress.Loopback,0), new(IPAddress.Loopback,443), "localhost", null!, null!, new("instance", "org-a", "hub-a", "session", 1));
try
{
    await SessionOrchestratorLab.RunServiceCoreAsync(profile, options,
        () => new SessionControlLab(new DriverControlLab(io2)),
        (_, _) => throw new Exception("connexion QUIC appelée trop tôt"), CancellationToken.None,
        new ActiveTrialReadinessGateLab(), new KernelRecoveryFenceTrialLab());
    throw new Exception("refus attendu");
}
catch (NotSupportedException) { }
if (io2.Calls != 1 || !io2.Disposed) throw new Exception("IOCTL supplémentaire ou contrôle non fermé");
Console.WriteLine("PASS: KVC1 absent, invalide ou en erreur bloque la capacité ; refus actif avant identité, bind, QUIC et bail");
static void Expect<T>(Action f) where T : Exception { try { f(); } catch (T) { return; } throw new Exception("Exception attendue : " + typeof(T).Name); }
sealed class FakeIo : IDriverControlIoLab
{
    public int Mode, Calls; public bool Disposed;
    public uint Call(uint code, byte[] input, byte[]? output)
    {
        Calls++;
        if (code != DriverControlLab.CapsCode) throw new Exception("IOCTL inattendu");
        if (Mode == 2) throw new IOException("échec simulé");
        "KVC1\u0001\0\0\0\0\0\0\0\0\0\0\0"u8.CopyTo(output!);
        output![8] = Mode == 3 ? (byte)0 : (byte)1;
        if (Mode == 1) output[15] = 1;
        return 16;
    }
    public void Dispose() => Disposed = true;
}
