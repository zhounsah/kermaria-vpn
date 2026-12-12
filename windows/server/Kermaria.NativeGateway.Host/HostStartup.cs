using System.Net;
using System.Text.Json;
using Kermaria.NetworkAccess;

namespace Kermaria.NativeGateway.Host;

internal sealed record HostCommand(bool PrepareBaseline,string ConfigPath)
{
    internal static HostCommand Parse(string[] args)
    {
        if(args.Length==2&&args[0]=="--config"&&Path.IsPathFullyQualified(args[1]))return new(false,args[1]);
        if(args.Length==3&&args[0]=="--prepare-baseline"&&args[1]=="--config"&&Path.IsPathFullyQualified(args[2]))return new(true,args[2]);
        throw new ArgumentException("Formes autorisées : --config chemin privé ; --prepare-baseline --config chemin privé.");
    }
}
internal sealed class HostRoot : IDisposable
{
    private readonly FileStream exclusive;
    internal NativeGatewayRuntimeConfig Config{get;}
    internal FileHostLedgerStore Store{get;}
    internal HostLedger Ledger{get;}
    internal string Digest{get;}
    internal HostRoot(string path)
    {
        Config=HostConfiguration.Read(path);HostConfiguration.CheckMachine(Config);
        if(Directory.EnumerateFiles(Config.StateRoot,".host-write-*").Any())throw new InvalidDataException("Écriture durable interrompue : récupération explicite nécessaire.");
        string lockPath=Path.Combine(Config.StateRoot,"host.lock");if(File.Exists(lockPath))HostStateSecurity.PrivatePath(lockPath,false);
        exclusive=new FileStream(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        try
        {
            Store=new(Config.StateRoot);Digest=HostConfiguration.StateDigest(Config);
            Ledger=new(Store,Digest);
            if(Ledger.Unclosed.Length!=0)throw new InvalidDataException("Récupération des baux/proofs requise ; baseline gardée, aucun reset.");
        }
        catch{exclusive.Dispose();throw;}
    }
    internal static void PrepareBaseline(string configPath)
    {
        using var root=new HostRoot(configPath);
        Action verifyNoPpp;
        using var daemon = root.Config.WindowsIpsecRegistrationSha256 is null ? null :
            new WindowsIpsecDaemonScope(WindowsIpsecRegistration.Read(root.Config), IPAddress.Parse(root.Config.PhysicalAddress));
        if (daemon is not null)
        {
            verifyNoPpp = daemon.EnsureReady;
        }
        else if (HostConfiguration.WireGuardOnly(root.Config))
        {
            verifyNoPpp = new SystemHostAuthorization().Check;
        }
        else
        {
            using var service = new System.ServiceProcess.ServiceController("RemoteAccess");
            if (service.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
                throw new InvalidOperationException("Préparer la baseline avant le démarrage RRAS ; service non arrêté.");
            verifyNoPpp = WindowsHostTransport.EnsureNoExistingPpp;
        }
        using var admission = new PersistentHostAdmission(root.Config, root.Store, root.Digest, verifyNoPpp);
        admission.EnsureIntact();
        HostAudit.Log.Resource("baseline.prepared",root.Config.ServerMachineId.ToString("D"),root.Ledger.Epoch);
        Console.WriteLine(JsonSerializer.Serialize(new NativeBackendReply(true,"baseline-prepared"),ManagedNativeContract.Json));
    }
    public void Dispose()=>exclusive.Dispose();
}
