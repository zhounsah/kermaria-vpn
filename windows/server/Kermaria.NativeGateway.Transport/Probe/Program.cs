using System.Text.Json;
using Kermaria.NativeGateway.Transport;
using Kermaria.Rras;
using Kermaria.NetworkAccess;

if (args is ["--observe-l2tp-ipsec", var local, var peer])
{
    try
    {
        var snapshot = new WindowsL2tpIpsecEvidenceSource().ObserveStrongSwanContexts(local, peer);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            Schema = "kermaria-l2tp-kernel-observation-v1",
            snapshot.ObservedAt, snapshot.PacketAssociationAvailable, snapshot.Contexts,
            Meaning = "SA inventory only; not packet attribution, traffic proof, or admission"
        }));
        return 0;
    }
    catch (Exception e) when (e is ArgumentException or System.ComponentModel.Win32Exception or
        InvalidDataException or PlatformNotSupportedException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine(JsonSerializer.Serialize(new { Error = e.GetType().Name,
            NativeCode = e is System.ComponentModel.Win32Exception native ? (int?)native.NativeErrorCode : null }));
        return 1;
    }
}

if(args.Length is 2 or 3 && args[0] == "--discover-l2tp")
{
    string configPath = args[1];
    try
    {
        if(!Path.IsPathFullyQualified(configPath)||(File.GetAttributes(configPath)&FileAttributes.ReparsePoint)!=0)throw new UnauthorizedAccessException("Fichier de configuration local absolu requis.");
        var config=ManagedNativeContract.Read<NativeGatewayRuntimeConfig>(File.ReadAllBytes(configPath));
        var plan=new RrasTransportPlan(Environment.MachineName,config.ServerMachineId,config.Hub,config.RasPoolPrefix,config.RasGatewayIp,
            500,1701,config.ServerCertificateThumbprint,config.BorrowedNatName,config.BorrowedNatPrefix);
        var policy=RrasRoleSnapshotHelper.DiscoverL2tpPortPolicy(plan);
        string json = JsonSerializer.Serialize(policy);
        if (args.Length == 3)
        {
            string output = Path.GetFullPath(args[2]);
            string parent = Path.GetFullPath(config.StateRoot).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!output.StartsWith(parent, StringComparison.OrdinalIgnoreCase) || File.Exists(output)) throw new UnauthorizedAccessException("Sortie de decouverte hors racine privee");
            using var file = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(System.Text.Encoding.UTF8.GetBytes(json)); file.Flush(true);
        }
        Console.WriteLine(json);return 0;
    }
    catch(Exception e){Console.Error.WriteLine("Découverte MPR refusée : "+e.GetType().Name+" : "+e.Message);return 1;}
}

if (args.Length != 1 || args[0] != "--read-local")
{
    Console.Error.WriteLine("Usage : Transport.NativeProbe.exe --read-local | --discover-l2tp <runtime-config.json> | --observe-l2tp-ipsec <local-ip> <peer-ip>");
    return 2;
}
var capture = new MprAdminConnectionCorrelation().ReadSnapshot();
Console.WriteLine(JsonSerializer.Serialize(new
{
    Schema = "kermaria-rras-native-read-v1", Machine = Environment.MachineName,
    CapturedAt = capture?.CapturedAt, Status = capture?.Projection.Status.ToString(),
    NativeError = capture?.Projection.ErrorCode, Failure = capture?.ReadFailure,
    SessionCount = capture?.Projection.Sessions.Count, KerberosAuthenticated = false, AdmissionEnabled = false,
    Connections = capture?.NativeDetails.Select(r => new
    {
        r.SessionId, ClientAddress = r.ClientAddress?.ToString(), ServerAddress = r.ServerAddress?.ToString(),
        r.Ipv4SubInterfaceIndex, r.ProjectionType, r.NegotiationError, r.ResolvedInterface, r.CoordinatesStatus,
        InterfaceLink = "alias-correlation-only-not-a-binding-proof"
    })
}));
return capture?.Projection.Status == SessionReadStatus.Available ? 0 : 1;
