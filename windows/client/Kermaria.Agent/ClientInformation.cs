using System.Reflection;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal static class ClientInformation
{
    internal static object Read()
    {
        L3ActiveProfile[] profiles=[];string enrollment="unconfigured";
        string? subject=null;DateTimeOffset? expires=null;
        try{
            profiles=L3ActiveProfiles.Load().ToArray();
            if(profiles.Length>0){
                using var cert=LabServiceCertificates.Find(StoreName.My,Convert.FromHexString(profiles[0].ClientSha256),false);
                subject=cert.GetNameInfo(X509NameType.SimpleName,false);expires=new DateTimeOffset(cert.NotAfter.ToUniversalTime());
                enrollment=cert.HasPrivateKey?"configured":"unavailable";
            }
        }catch(FileNotFoundException){ }
        catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException or ArgumentException){enrollment="unavailable";}
        string updater="Unavailable";
        try{
            using var search=new System.Management.ManagementObjectSearcher("SELECT State FROM Win32_Service WHERE Name='KermariaVpnL3ActiveUpdate'");using var rows=search.Get();
            var states=rows.Cast<System.Management.ManagementObject>().Select(r=>(string)r["State"]).ToArray();
            updater=states.Length==0?"NotInstalled":states.Length==1?(states[0]=="Running"?"Running":"Stopped"):"Unavailable";
        }catch(System.Management.ManagementException){ }
        return new{
            ProductVersion=Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]??"Indisponible",
            DeviceName=Environment.MachineName,EnrollmentState=enrollment,CertificateSubject=subject,CertificateExpiresAt=expires,UpdaterState=updater,
            Profiles=profiles.Select(p=>new{p.Id,Name=p.DisplayName,Server=p.ServerName,p.Organization,ConfiguredAddress=p.LocalIp,DnsServers=p.DnsServers??[]}).ToArray(),
            AuthenticationMethods=new[]{
                new{Method="Certificate",Available=enrollment=="configured",Detail="Identité du poste installée ; autorisation vérifiée par le serveur à la connexion."},
                new{Method="Windows",Available=false,Detail="Authentification Windows automatique non disponible dans cette version."},
                new{Method="Account",Available=false,Detail="Authentification par compte utilisateur non disponible dans cette version."},
                new{Method="Sso",Available=false,Detail="Authentification SSO par navigateur non disponible dans cette version."}
            }
        };
    }
}
