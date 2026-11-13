using System.Text.Json;

internal static class NetworkComputerGroupTests
{
    internal static void Run()
    {
        static void Check(bool ok) { if (!ok) throw new Exception("Contrôle de groupe inattendu"); }
        static void Denied(Action action) { try { action(); } catch (MachineAuthorizationDeniedException) { return; } throw new Exception("Refus attendu"); }
        string group = "S-1-5-21-111-222-333-1100", computer = "S-1-5-21-111-222-333-1200";
        int calls=0;
        bool Allow(string c, string g) { calls++; Check(c==computer && g==group); return true; }
        WindowsComputerGroupAuthorization.RequireAuthorization(null, null, (_,_) => throw new Exception());
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization("", computer, Allow));
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization(group, null, Allow));
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization(group, "S-1-5-18", Allow));
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization(group, "S-1-5-21-111-222-444-1200", Allow));
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization(group, computer, (_,_) => false));
        Denied(() => WindowsComputerGroupAuthorization.RequireAuthorization(group, computer, (_,_) => throw new Exception()));
        WindowsComputerGroupAuthorization.RequireAuthorization(group, computer, Allow); Check(calls==1);
        string user="S-1-5-21-111-222-333-1300";
        NetworkGrantAuthority.RequireWindowsUser([user],user,false);
        Denied(()=>NetworkGrantAuthority.RequireWindowsUser([user],null,false)); // Certificate-only bypass denied.
        Denied(()=>NetworkGrantAuthority.RequireWindowsUser([user],computer,false));
        Denied(()=>NetworkGrantAuthority.RequireWindowsUser([],user,false));
        NetworkGrantAuthority.RequireWindowsUser([user],null,true); // Gateway keeps its own machine identity.
        NetworkGrantAuthority.RequireWindowsUser(null,null,false); // Explicit legacy certificate mode.
        Check(WindowsNetworkLogin.IsKerberos(true,false,"Kerberos"));
        Check(!WindowsNetworkLogin.IsKerberos(true,false,"NTLM"));
        Check(!WindowsNetworkLogin.IsKerberos(true,false,"Negotiate"));
        Check(!WindowsNetworkLogin.IsKerberos(false,false,"Kerberos"));
        Check(!WindowsNetworkLogin.IsKerberos(true,true,"Kerberos"));
        string clientCert=new('a',64), gatewayCert=new('b',64);
        var peer=new NetworkPeerBinding("client-a",clientCert,gatewayCert,"192.0.2.2","192.0.2.1","02:00:00:00:00:02","02:00:00:00:00:01","hub",1000,1001,0,computer);
        var bindings=new NetworkBindings("kermaria-network-bindings-v1","org-test",[peer],group);
        var json=new JsonSerializerOptions(JsonSerializerDefaults.Web) { RespectRequiredConstructorParameters=true };
        var legacy=JsonSerializer.Serialize(bindings with { AllowedComputerGroupSid=null, Peers=[peer with { ComputerSid=null }] },json).Replace(",\"computerSid\":null","").Replace(",\"allowedComputerGroupSid\":null","");
        Check(JsonSerializer.Deserialize<NetworkBindings>(legacy,json) is { AllowedComputerGroupSid:null, Peers: [{ ComputerSid:null }] });
        Console.WriteLine("Groupe réseau : décisions injectées et compatibilité JSON ; LDAP natif non testé.");
    }
}
