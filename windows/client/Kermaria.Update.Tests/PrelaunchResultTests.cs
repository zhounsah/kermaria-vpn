using System.Net;
using Kermaria.Update;

internal static class PrelaunchResultTests
{
    internal static async Task RunAsync()
    {
        string root = Path.Combine(Path.GetTempPath(),"kvp-prelaunch-result-"+Guid.NewGuid().ToString("N")); Directory.CreateDirectory(root);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var order = new Deployment("kermaria-update-deployment-v2","c2",Guid.NewGuid().ToString("D"),6,1,"0.2.1",now.AddHours(-1),now.AddMinutes(-30),false,new Package("https://updates.example/p.msi",1,new string('A',64),"fixture"));
            using var handler = new Replies(); using var http = new HttpClient(handler);
            Task<string> Send(Deployment value) => PrelaunchResultReporter.ReportAsync(root,value,new Uri("https://updates.example/"),http,_=>{},CancellationToken.None);
            try { await Send(order); throw new Exception("503 accepté"); } catch (InvalidDataException) { }
            if (File.Exists(Path.Combine(root,"prelaunch-result-acked.v1"))) throw new Exception("Faux accusé");
            if (await Send(order) != "prelaunch_failure_acknowledged" || handler.Bodies.Count != 2 || handler.Bodies[0] != handler.Bodies[1] || handler.Keys[0] != handler.Keys[1]) throw new Exception("Échec non idempotent");
            if (!handler.Bodies[1].Contains("\"state\":\"failed\"")) throw new Exception("Faux succès préinstallation");
            if (await Send(order) != "prelaunch_failure_acknowledged" || handler.Bodies.Count != 2) throw new Exception("Accusé non durable");
            try { await Send(order with { Sequence = 7 }); throw new Exception("Résultat d'un autre ordre accepté"); } catch (InvalidDataException) { }
            File.WriteAllText(Path.Combine(root,"prelaunch-result-acked.v1"),new string('0',64));
            try { await Send(order); throw new Exception("Accusé altéré accepté"); } catch (InvalidDataException) { }
            if (handler.Bodies.Count != 2) throw new Exception("Résultat ambigu renvoyé");
            Console.WriteLine("PASS : échec préinstallation, reprise HTTP et accusé durable sur doubles");
        }
        finally { Directory.Delete(root,true); }
    }
    private sealed class Replies : HttpMessageHandler
    {
        internal readonly List<string> Bodies = new(), Keys = new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            if (request.Method != HttpMethod.Post || request.RequestUri?.AbsolutePath != "/machine/v1/updates/results") throw new Exception("Destination résultat incorrecte");
            Bodies.Add(await request.Content!.ReadAsStringAsync(token)); Keys.Add(request.Headers.GetValues("Idempotency-Key").Single());
            return new HttpResponseMessage(Bodies.Count == 1 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK);
        }
    }
}
