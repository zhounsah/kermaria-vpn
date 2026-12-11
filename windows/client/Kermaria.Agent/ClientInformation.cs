using System.Reflection;
using System.Security.Cryptography.X509Certificates;

namespace Kermaria.Agent;

internal static class ClientInformation
{
    internal static ClientPresentationPolicy PresentPolicy(ClientPresentationPolicy policy,
        IReadOnlyList<ClientConnectionProfile> profiles)
    {
        if (policy.ForcedProfileId is not { } forced) return policy;
        var matches = profiles.Where(profile => ActiveConnectionPolicy.ProfileIdEquals(profile.Id, forced))
            .Take(2).ToArray();
        // ClientInfo consumers select an exact inventory ID. Keep the original
        // constraint when no single inventory entry can be resolved.
        return matches.Length == 1 && matches[0].Id != forced ? policy with { ForcedProfileId = matches[0].Id } : policy;
    }

    internal static object Read(ClientConnectionProfile[]? authorizedProfiles = null, ClientPresentationPolicy? presentationPolicy = null, string? detailedState = null)
    {
        L3ActiveProfile[] profiles=[];string enrollment="unconfigured";
        string? subject=null,issuer=null;DateTimeOffset? expires=null;
        try{
            if(L3ActiveProfiles.HasProfiles)profiles=L3ActiveProfiles.Load().ToArray();
            if(profiles.Length>0 && profiles[0].Authentication == "DirectoryPassword" && string.IsNullOrEmpty(profiles[0].ClientSha256)) enrollment="configured";
            else if(profiles.Length>0){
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
        var listedProfiles = authorizedProfiles ?? ClientConnectionProfiles.Load();
        return new{
            ProductVersion=Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]??"Indisponible",
            DeviceName=Environment.MachineName,EnrollmentState=enrollment,CertificateSubject=subject,CertificateIssuer=issuer,CertificateExpiresAt=expires,UpdaterState=updater,
            Profiles=listedProfiles,
            PresentationPolicy=PresentPolicy(presentationPolicy ?? new ClientPresentationPolicy(), listedProfiles),
            DetailedState=detailedState,
            Protocols=Kermaria.ServiceProtocol.VpnProtocols.Catalog(),
            AuthenticationMethods=new[]{
                new{Method="Certificate",Available=subject is not null && enrollment=="configured",Detail=subject is not null && enrollment=="configured"?"Identité du poste installée ; autorisation vérifiée par le serveur à la connexion.":"Aucune identité VPN active pour ce poste."},
                new{Method="Windows",Available=profiles.Any(p=>p.WindowsAuthenticationEndpoint is not null),Detail=profiles.Any(p=>p.WindowsAuthenticationEndpoint is not null)?"Session Windows de l’utilisateur ; Kerberos requis à la connexion et au renouvellement des droits.":"Authentification Windows non configurée."},
                new{Method="Account",Available=profiles.Any(p=>p.Authentication=="DirectoryPassword"),Detail=profiles.Any(p=>p.Authentication=="DirectoryPassword")?"Compte VPN requis ; l’admission et les droits restent vérifiés par le serveur.":"Authentification par compte non configurée."},
                new{Method="Sso",Available=false,Detail="Authentification SSO par navigateur non disponible dans cette version."}
            }
        };
    }
}
