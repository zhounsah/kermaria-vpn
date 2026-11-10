using System.Reflection;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal static class ClientInformation
{
    internal static object Read()
    {
        L3ActiveProfile[] profiles=[];string enrollment="unconfigured";
        string? subject=null,issuer=null;DateTimeOffset? expires=null;
        try{
            if(File.Exists(Path.Combine(L3ActiveProfiles.DirectoryPath,"profiles.json")))profiles=L3ActiveProfiles.Load().ToArray();
            if(profiles.Length>0){
                using var cert=LabServiceCertificates.Find(StoreName.My,Convert.FromHexString(profiles[0].ClientSha256),false);
                subject=cert.GetNameInfo(X509NameType.SimpleName,false);issuer=cert.Issuer;expires=new DateTimeOffset(cert.NotAfter.ToUniversalTime());
                enrollment=cert.HasPrivateKey?"configured":"unavailable";
            }
        }catch(FileNotFoundException){ }
        catch(Exception e)when(e is IOException or UnauthorizedAccessException or InvalidDataException or System.Security.Cryptography.CryptographicException or ArgumentException){enrollment="unavailable";}
        string updater="Unavailable";
        try{
            string name=L3ActiveSession.RequirePolicyService?Kermaria.ServiceProtocol.ServiceNames.Updater:"KermariaVpnL3ActiveUpdate";
            using var search=new System.Management.ManagementObjectSearcher($"SELECT State FROM Win32_Service WHERE Name='{name}'");using var rows=search.Get();
            var states=rows.Cast<System.Management.ManagementObject>().Select(r=>(string)r["State"]).ToArray();
            updater=states.Length==0?"NotInstalled":states.Length==1?(states[0]=="Running"?"Running":"Stopped"):"Unavailable";
        }catch(System.Management.ManagementException){ }
        return new{
            ProductVersion=Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]??"Indisponible",
            DeviceName=Environment.MachineName,EnrollmentState=enrollment,CertificateSubject=subject,CertificateIssuer=issuer,CertificateExpiresAt=expires,UpdaterState=updater,
            Profiles=profiles.Select(p=>new{p.Id,Name=p.DisplayName,Server=p.ServerName,p.Organization,ConfiguredAddress=p.LocalIp,DnsServers=p.DnsServers??[],Authentication=p.Protocol!=Kermaria.ServiceProtocol.VpnProtocols.Kermaria?"Unavailable":p.WindowsAuthenticationEndpoint is null?"Certificate":"Kerberos",p.Protocol}).ToArray(),
            Protocols=Kermaria.ServiceProtocol.VpnProtocols.Catalog(),
            AuthenticationMethods=new[]{
                new{Method="Certificate",Available=enrollment=="configured",Detail=enrollment=="configured"?"Identité du poste installée ; autorisation vérifiée par le serveur à la connexion.":"Aucune identité VPN active pour ce poste."},
                new{Method="Windows",Available=profiles.Any(p=>p.WindowsAuthenticationEndpoint is not null),Detail=profiles.Any(p=>p.WindowsAuthenticationEndpoint is not null)?"Session Windows de l’utilisateur ; Kerberos requis à la connexion et au renouvellement des droits.":"Authentification Windows non configurée."},
                new{Method="Account",Available=false,Detail="Authentification par compte utilisateur non disponible dans cette version."},
                new{Method="Sso",Available=false,Detail="Authentification SSO par navigateur non disponible dans cette version."}
            }
        };
    }
}
