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
        static X509Certificate2 Cert(RSA key,bool ca)
        {
            var req=new CertificateRequest("CN=fixture",key,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca,false,0,true));
            return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddDays(1));
        }
        using var root=Cert(rootKey,true);using var leaf=Cert(leafKey,false);using var fallback=Cert(fallbackKey,false);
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
