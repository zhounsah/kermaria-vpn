internal static class ActiveEngineMetadataTests
{
    internal static void Run()
    {
        static void Check(bool ok){if(!ok)throw new Exception("Métadonnées moteur actif incorrectes");}
        var snapshot=new EngineSnapshot(2,"PREPRODUCTION_CANDIDATE","org","available",[],[new("hub",1,"connected"),new("hub",2,"connected")]);
        string client=new('a',64),gateway=new('b',64);
        var binding=new NetworkPeerBinding("pc",client,gateway,"192.0.2.1","192.0.2.2","020000000001","020000000002","hub",1,2,10);
        var bindings=new NetworkBindings("kermaria-network-bindings-v1","org",[binding]);
        var effective=new EffectiveSessions("PREPRODUCTION_CANDIDATE","org","8",[new("hub",1,new string('1',32),"connected",client),new("hub",2,new string('2',32),"connected",gateway)]);
        var result=EngineStatusClient.IdentifyActive(snapshot,effective,bindings);
        Check(result.ConnectedClients==1&&result.Sessions[0].ClientId=="pc"&&result.Sessions[1].Role=="gateway"&&result.Sessions[1].ClientId is null);
        Check(EngineStatusClient.IdentifyActive(snapshot,effective with{Sessions=[effective.Sessions[0]]},bindings).ConnectedClients is null);
        Check(EngineStatusClient.IdentifyActive(snapshot,effective with{Sessions=[effective.Sessions[0] with{CertificateThumbprint=new string('c',64)},effective.Sessions[1]]},bindings).ConnectedClients is null);
        Check(EngineStatusClient.IdentifyActive(snapshot with{Sessions=[]},effective with{Sessions=[]},bindings).ConnectedClients==0);
        Console.WriteLine("PASS : identité issue du certificat de session, passerelle distincte, compte inconnu sans preuve (fixtures).");
    }
}
