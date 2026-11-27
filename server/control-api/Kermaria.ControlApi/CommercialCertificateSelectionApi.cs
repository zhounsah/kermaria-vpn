using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class CommercialCertificateSelectionApi
{
    static bool Suitable(X509Certificate2 certificate)
    {
        if(!certificate.HasPrivateKey||certificate.NotBefore.ToUniversalTime()>DateTime.UtcNow||certificate.NotAfter.ToUniversalTime()<=DateTime.UtcNow)return false;
        var ca=certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();if(ca?.CertificateAuthority==true)return false;
        var usage=certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        return usage is null||usage.EnhancedKeyUsages.Cast<Oid>().Any(o=>o.Value is "1.3.6.1.5.5.7.3.1" or "2.5.29.37.0");
    }
    public static void Map(WebApplication app,string root,Func<string> actor)
    {
        MapRequests(app,root,actor);
        app.MapGet("/api/v1/engine-setup/server-certificates",()=>{
            if(!OperatingSystem.IsWindows())return Results.Json(new{available=false,reason="windows_certificate_store_required"},statusCode:503);
            try{
                using var store=new X509Store(StoreName.My,StoreLocation.LocalMachine);store.Open(OpenFlags.ReadOnly|OpenFlags.OpenExistingOnly);
                var certificates=store.Certificates.Cast<X509Certificate2>().Where(Suitable).Take(257).ToArray();
                if(certificates.Length>256)return Results.Json(new{available=false,reason="certificate_inventory_bound_exceeded"},statusCode:503);
                return Results.Json(new{available=true,source="local_machine_certificate_store",certificates=certificates.Select(c=>new{sha256=c.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(),subject=c.Subject,issuer=c.Issuer,notAfter=c.NotAfter.ToUniversalTime(),hasPrivateKey=c.HasPrivateKey}),keyAccessPerformed=false,chainValidationPerformed=false,activeCertificateObserved=false});
            }catch(Exception e)when(e is CryptographicException or UnauthorizedAccessException or System.Security.SecurityException){return Results.Json(new{available=false,reason="certificate_inventory_unavailable"},statusCode:503);}
        });
        app.MapPost("/api/v1/engine-setup/server-certificates/select",async(HttpContext context)=>{
            if(!OperatingSystem.IsWindows())return Results.StatusCode(503);
            if(!context.Request.HasJsonContentType()||context.Request.ContentLength is null or <1 or >4096)return Results.BadRequest();
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);deadline.CancelAfter(TimeSpan.FromSeconds(5));
            using var memory=new MemoryStream();byte[] chunk=new byte[1024];int count;
            while((count=await context.Request.Body.ReadAsync(chunk,deadline.Token))!=0){if(memory.Length+count>4096)return Results.BadRequest();memory.Write(chunk,0,count);}
            using var doc=JsonDocument.Parse(memory.ToArray());ConfigurationStore.Unique(doc.RootElement);
            if(doc.RootElement.ValueKind!=JsonValueKind.Object||doc.RootElement.EnumerateObject().Count()!=1||!doc.RootElement.TryGetProperty("sha256",out var pin)||pin.ValueKind!=JsonValueKind.String)return Results.BadRequest();
            string hash=pin.GetString()??"";if(hash.Length!=64||!hash.All(Uri.IsHexDigit))return Results.BadRequest();
            string reason=CommercialAuditReason.Read(context),who=actor();if(string.IsNullOrWhiteSpace(who))return Results.Unauthorized();
            using var store=new X509Store(StoreName.My,StoreLocation.LocalMachine);store.Open(OpenFlags.ReadOnly|OpenFlags.OpenExistingOnly);
            var found=store.Certificates.Cast<X509Certificate2>().Where(c=>string.Equals(c.GetCertHashString(HashAlgorithmName.SHA256),hash,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(found.Length!=1||!Suitable(found[0]))return Results.Conflict(new{error="certificate_changed_or_unsuitable"});
            return Results.Json(SelectCertificate(root,found[0],who,reason));
        });
    }

    private static object SelectCertificate(string root,X509Certificate2 selected,string actor,string reason,bool chainVerified=false)
    {
        string hash=selected.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        string directory=Path.Combine(root,"selected-server-certificates");StorageSecurity.EnsurePrivateDirectory(directory,machineOwned:true);
        string path=Path.Combine(directory,hash+".der");
        if(File.Exists(path)){StorageSecurity.Verify(path,false);if(!CryptographicOperations.FixedTimeEquals(SHA256.HashData(File.ReadAllBytes(path)),Convert.FromHexString(hash)))throw new InvalidDataException("Existing public certificate differs");}
        else WriteNewCertificateArtifact(path,selected.RawData);
        string audit=Path.Combine(directory,"selection-"+Guid.NewGuid().ToString("N")+".json");
        WriteNewCertificateArtifact(audit,JsonSerializer.SerializeToUtf8Bytes(new{actor,reason,at=DateTimeOffset.UtcNow,sha256=hash,privateKeyExported=false,activated=false}));
        return new{available=true,certificatePath=path,sha256=hash,subject=selected.Subject,issuer=selected.Issuer,notAfter=selected.NotAfter.ToUniversalTime(),keyAccessPerformed=chainVerified,chainValidationPerformed=chainVerified,activated=false};
    }
}
