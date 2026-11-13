using System.Net;
using System.Text;
using System.Text.Json;
using Kermaria.Agent;
using Kermaria.ServiceProtocol;

internal static class ServiceArchitectureTests
{
    internal static async Task Run()
    {
        static void Check(bool ok){if(!ok)throw new Exception("Architecture de services : invariant violé");}
        static void Deny(Action action){try{action();}catch(UnauthorizedAccessException){return;}throw new Exception("Autorisation inattendue");}
        Check(ServiceNames.All.Length==5&&ServiceNames.All.Distinct(StringComparer.Ordinal).Count()==5);
        Check(!ServiceNames.Valid("KermariaVpnL3ActiveClient"));
        string nonce=new('A',64),forwardNonce=new('B',64);
        foreach(string operation in new[]{"ClientInfo","Status","Disconnect","ListProfiles"}) {
            var request=new L3ActiveControlRequest(1,nonce,operation);
            string forwarded=JsonSerializer.Serialize(request with{Challenge=forwardNonce});
            Check(L3ActiveControlPipe.Parse(forwarded,forwardNonce).Operation==operation);
            using var doc=JsonDocument.Parse(forwarded);Check(doc.RootElement.EnumerateObject().Count()==3);
        }
        var connect=new L3ActiveControlRequest(1,forwardNonce,"Connect","a");Check(L3ActiveControlPipe.Parse(JsonSerializer.Serialize(connect),forwardNonce).ProfileId=="a");
        using(var message=new MemoryStream(Encoding.UTF8.GetBytes("réponse\n")))Check(await LocalServicePipe.Read(message,CancellationToken.None)=="réponse");
        bool oversized=false;using(var message=new MemoryStream(Encoding.UTF8.GetBytes("abcde\n")))try{await LocalServicePipe.Read(message,CancellationToken.None,3);}catch(InvalidDataException){oversized=true;}Check(oversized);
        var p=new L3ActiveProfile("a","A","020000000001","020000000002","192.0.2.1","192.0.2.2",1,10,1,"Kermaria VPN","192.0.2.3","192.0.2.4",4433,"vpn.example","org","hub",new string('A',64),new string('B',64));
        var now=DateTimeOffset.UtcNow;var proof=new PolicyDecision(true,InstalledPolicy.Hash(p),"fixture",now);
        InstalledPolicy.RequireDecision(p,proof,now);
        Deny(()=>InstalledPolicy.RequireDecision(p,proof with{Allowed=false},now));
        Deny(()=>InstalledPolicy.RequireDecision(p,proof with{CheckedAt=now.AddSeconds(-11)},now));
        Deny(()=>InstalledPolicy.RequireDecision(p,proof with{CheckedAt=now.AddMinutes(1)},now));
        Deny(()=>InstalledPolicy.RequireDecision(p with{ClientSha256=new string('C',64)},proof,now));
        Deny(()=>InstalledPolicy.RequireDecision(p,null,now));
        Check(!ActiveConnectionPolicy.Retryable(new UnauthorizedAccessException()));
        Check(!ActiveConnectionPolicy.Retryable(new InvalidDataException()));
        Check(!ActiveConnectionPolicy.Retryable(new HttpRequestException("fixture",null,HttpStatusCode.Forbidden)));
        Check(ActiveConnectionPolicy.Retryable(new IOException()));
        Check(ActiveConnectionPolicy.Retryable(new HttpRequestException("fixture",null,HttpStatusCode.ServiceUnavailable)));
        Check(ActiveConnectionPolicy.RetryDelay(100)==TimeSpan.FromSeconds(60));
        Check(ActiveConnectionPolicy.RetryDelay(0)<ActiveConnectionPolicy.RetryDelay(1));
        var old=JsonSerializer.Deserialize<L3ActiveProfile>(JsonSerializer.Serialize(p));Check(old is {AutomaticTransportBinding:false,WindowsAuthenticationEndpoint:null});
        Console.WriteLine("PASS architecture : cinq rôles, messages bornés, politique liée/fraîche, refus sans politique, reprises bornées sans repli d’authentification (fixtures ; aucun service installé).");
    }
}
