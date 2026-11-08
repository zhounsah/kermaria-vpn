using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Update;

internal static class RepairReconciliationTests
{
    internal static async Task RunAsync()
    {
        string root=Path.Combine(Path.GetTempPath(),"kvp-repair-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
        try {
            using var key=ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var now=DateTimeOffset.UtcNow;
            var order=new Deployment("kermaria-update-deployment-v2","c",Guid.NewGuid().ToString("D"),10,5,"0.2.5",now.AddMinutes(-10),now.AddMinutes(-1),false,new Package("https://updates.example/p.msi",1,new string('A',64),"fixture"));
            byte[] payload=JsonSerializer.SerializeToUtf8Bytes(order,new JsonSerializerOptions(JsonSerializerDefaults.Web));
            byte[] envelope=JsonSerializer.SerializeToUtf8Bytes(new {payload=Convert.ToBase64String(payload),signature=Convert.ToBase64String(key.SignData(payload,HashAlgorithmName.SHA256,DSASignatureFormat.IeeeP1363FixedFieldConcatenation))});
            File.WriteAllBytes(Path.Combine(root,"order.json"),envelope);
            File.WriteAllText(Path.Combine(root,"handoff.v1.json"),JsonSerializer.Serialize(new HandoffRecord(order.DeploymentId,order.Sequence,order.Version,order.Package.Sha256)));
            var journal=new ApplyJournal(root,_=>{},_=>{});journal.Write(new ApplyRecord(order.DeploymentId,order.Version,order.Package.Sha256,"installer_returned",0));
            var replay=new ReplayState(order.Sequence,order.DeploymentId,Convert.ToHexString(SHA256.HashData(envelope)));
            using var handler=new Reply();using var http=new HttpClient(handler);
            Task<string> Send(Func<Deployment,Task<bool>> repaired) => UpdateResults.ReportLockedAsync(root,replay,"c",new Uri("https://updates.example/"),key,http,_=>{},_=>{},_=>InstallationHealth.Verified,CancellationToken.None,_=>false,true,repaired);
            if(await Send(_=>Task.FromResult(false))!="version_observed_health_unverified" || handler.Count!=0)throw new Exception("Réparation non vérifiée annoncée");
            try {await Send(_=>throw new InvalidDataException("santé native absente"));throw new Exception("Échec de preuve accepté");}catch(InvalidDataException){}
            if(journal.Read()!.Phase!="installer_returned" || handler.Count!=0)throw new Exception("Journal promu sans preuve");
            if(await Send(_=>Task.FromResult(true))!="result_acknowledged" || journal.Read()!.Phase!="healthy" || handler.Count!=1)throw new Exception("Réparation vérifiée non acquittée");
            Console.WriteLine("PASS : réparation explicite, refus de preuve absente et accusé après santé sur doubles");
        }finally{Directory.Delete(root,true);}
    }
    private sealed class Reply:HttpMessageHandler {
        internal int Count;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){Count++;return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));}
    }
}
