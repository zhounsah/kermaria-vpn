using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

static class ProfileFallbackTests
{
    public static void Run()
    {
        using var rootKey=RSA.Create(2048);
        using var leafKey=RSA.Create(2048);
        using var fallbackKey=RSA.Create(2048);
        using var extraKey=RSA.Create(2048);using var extra2Key=RSA.Create(2048);using var clientKey=RSA.Create(2048);
        static X509Certificate2 Cert(RSA key,bool ca)
        {
            var req=new CertificateRequest("CN=fixture",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca,false,0,true));
            return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddDays(1));
        }
        using var root=Cert(rootKey,true);using var leaf=Cert(leafKey,false);using var fallback=Cert(fallbackKey,false);
        using var extra=Cert(extraKey,false);using var extra2=Cert(extra2Key,false);using var client=Cert(clientKey,false);
        var expiredRequest=new CertificateRequest("CN=expired",extraKey,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
        using var expired=expiredRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2),DateTimeOffset.UtcNow.AddDays(-1));
        string Der(X509Certificate2 c)=>Convert.ToBase64String(c.Export(X509ContentType.Cert));
        var input=new CommercialPolicyAuthoringApi.ProfileInput("fixture","org","hub","scope","021122334455","021122334466","10.7.0.2","10.7.0.1",1,61,1,"TAP","192.0.2.2","192.0.2.10",18443,"vpn.example.test",null,null,null,true,"DirectoryPassword",Der(root),Der(leaf));
        var method=typeof(CommercialPolicyAuthoringApi).GetMethod("BuildProfile",BindingFlags.NonPublic|BindingFlags.Static)!;
        CommercialPolicyAuthoringApi.ActiveProfile Build(CommercialPolicyAuthoringApi.ProfileInput i)
        {
            try{var built=method.Invoke(null,[i])!;return (CommercialPolicyAuthoringApi.ActiveProfile)built.GetType().GetField("Item1")!.GetValue(built)!;}
            catch(TargetInvocationException e) when(e.InnerException is InvalidDataException){throw e.InnerException;}
        }
        void Check(bool value,string message){if(!value)throw new Exception(message);}
        var historical=Build(input);
        string serialized=JsonSerializer.Serialize(historical);
        Check(serialized.Contains("\"TlsEndpoints\":[{\"Address\":\"192.0.2.10\",\"Port\":18443}]")&&!serialized.Contains("\"ServerCertificateSha256\""),"historical endpoint serialization changed");
        var secondary=new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.10",18444,Der(fallback)),new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.11",18443)};
        var result=Build(input with {TlsFallbacks=secondary});
        var bytes=JsonSerializer.SerializeToUtf8Bytes(result);
        using var doc=JsonDocument.Parse(bytes);var endpoints=doc.RootElement.GetProperty("TlsEndpoints");
        Check(endpoints.GetArrayLength()==3&&endpoints[1].GetProperty("Port").GetInt32()==18444&&endpoints[1].GetProperty("ServerCertificateSha256").GetString()==Convert.ToHexString(SHA256.HashData(fallback.RawData))&&!endpoints[2].TryGetProperty("ServerCertificateSha256",out _),"fallback order or pins incorrect");
        Check(result.TlsServerCertificateSha256==Convert.ToHexString(SHA256.HashData(leaf.RawData)),"primary pin changed");
        string Pin(X509Certificate2 c)=>Convert.ToHexString(SHA256.HashData(c.RawData));
        var withPins=Build(input with {ClientCertificateDerBase64=Der(client),AdditionalServerCertificateDerBase64=[Der(extra),Der(extra2)],
            TlsFallbacks=[secondary[0] with {AdditionalServerCertificateDerBase64=[Der(extra2),Der(leaf)]},secondary[1],
                new("192.0.2.12",18443,AdditionalServerCertificateDerBase64:[Der(fallback)])]});
        var scoped=withPins.TlsEndpoints!;
        Check(scoped[0].ServerCertificateSha256 is null&&scoped[0].AdditionalServerCertificateSha256!.SequenceEqual([Pin(extra),Pin(extra2)]),"primary extra order or base incorrect");
        Check(scoped[1].ServerCertificateSha256==Pin(fallback)&&scoped[1].AdditionalServerCertificateSha256!.SequenceEqual([Pin(extra2),Pin(leaf)]),"fallback extra scope or order incorrect");
        Check(scoped[2].ServerCertificateSha256 is null&&scoped[2].AdditionalServerCertificateSha256 is null,"primary extras leaked to fallback");
        Check(scoped[3].ServerCertificateSha256 is null&&scoped[3].AdditionalServerCertificateSha256!.SequenceEqual([Pin(fallback)]),"inherited fallback base incorrect");
        var profileJson=JsonSerializer.Serialize(withPins);
        Check(profileJson.Contains("\"AdditionalServerCertificateSha256\"")&&!profileJson.Contains(Der(extra)),"profile must contain pins, not DER");
        Check(!serialized.Contains("AdditionalServerCertificateSha256"),"legacy serialization gained extra pins");
        var modified=withPins with {TlsEndpoints=[scoped[0] with {AdditionalServerCertificateSha256=[Pin(extra2)]},..scoped.Skip(1)]};
        Check(!SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(withPins)).SequenceEqual(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(modified))),"profile hash does not bind nested pins");
        var webJson=new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var roundtrip=JsonSerializer.Deserialize<CommercialPolicyAuthoringApi.ProfileInput>(JsonSerializer.Serialize(input with {AdditionalServerCertificateDerBase64=[Der(extra)],TlsFallbacks=[secondary[0] with {AdditionalServerCertificateDerBase64=[Der(extra2)]}]},webJson),webJson)!;
        Check(roundtrip.AdditionalServerCertificateDerBase64![0]==Der(extra)&&roundtrip.TlsFallbacks![0].AdditionalServerCertificateDerBase64![0]==Der(extra2),"camelCase request round trip failed");
        void Reject(CommercialPolicyAuthoringApi.ProfileInput candidate)
        {
            try{Build(candidate);throw new Exception("invalid additional certificate accepted");}catch(InvalidDataException){}
        }
        foreach(var invalid in new string[][]{[],[null!],[""],["bad!"],[Convert.ToBase64String(new byte[8193])],[Der(root)],[Der(expired)],[Der(leaf)],[Der(client)],[Der(extra),Der(extra)],[Der(extra),Der(extra2),Der(fallback),Der(client)]})
            Reject(input with {ClientCertificateDerBase64=Der(client),AdditionalServerCertificateDerBase64=invalid});
        foreach(var invalid in new string[][]{[],[null!],["bad!"],[Der(root)],[Der(fallback)],[Der(client)],[Der(extra),Der(extra)]})
            Reject(input with {ClientCertificateDerBase64=Der(client),TlsFallbacks=[secondary[0] with {AdditionalServerCertificateDerBase64=invalid}]});
        Reject(input with {TlsFallbacks=[secondary[1] with {AdditionalServerCertificateDerBase64=[Der(leaf)]}]});
        Check(Build(input with {AdditionalServerCertificateDerBase64=[Der(extra),Der(extra2),Der(fallback)]}).TlsEndpoints![0].AdditionalServerCertificateSha256!.Length==3,"three extras rejected");
        byte[] document=JsonSerializer.SerializeToUtf8Bytes(new{Mode="ACTIVE_CANDIDATE",Profiles=new[]{result}});
        using(var envelope=JsonDocument.Parse(document))
            Check(System.Text.Encoding.UTF8.GetBytes(envelope.RootElement.GetProperty("Profiles")[0].GetRawText()).AsSpan().SequenceEqual(bytes),"profile hash bytes differ from document bytes");
        var seven=Enumerable.Range(1,7).Select(n=>new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.10",(ushort)(18443+n))).ToArray();
        Check(Build(input with {TlsFallbacks=seven}).TlsEndpoints!.Length==8,"seven fallbacks rejected");
        foreach(var invalid in new[]{Array.Empty<CommercialPolicyAuthoringApi.ProfileFallbackInput>(),Enumerable.Repeat(secondary[0],8).ToArray(),new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.10",18443)},new[]{secondary[0],secondary[0]},new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.11",0)},new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("127.0.0.1",1)},new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.11",1,Der(root))},new[]{new CommercialPolicyAuthoringApi.ProfileFallbackInput("192.0.2.11",1,"bad!")}})
        {
            try{Build(input with {TlsFallbacks=invalid});throw new Exception("invalid fallback accepted");}catch(InvalidDataException){}
        }
        Console.WriteLine("Profile fallback fixtures passed");
    }
}
