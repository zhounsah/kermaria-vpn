namespace Kermaria.Update;
internal sealed record UpdateProductProfile(string Mode, string UpgradeCode, string InstallDirectory,
    string AgentComponent, string AgentRelativePath, string UpdaterComponent, string UpdaterRelativePath,
    string AgentService, string UpdaterService)
{
    internal static readonly UpdateProductProfile Lab = new("LAB_ONLY", "{C31B33D4-78D9-4AAB-9850-59D24D32BE28}", "Kermaria VPN LAB_ONLY", "{C54D68C6-BDCA-480E-A5C4-B43CF356317A}", @"agent\Kermaria.Agent.exe", "{552BAA42-04A7-4316-9E39-C4F065F2B625}", @"updater\Kermaria.Update.Service.exe", "KermariaVpnLabAgent", "KermariaVpnUpdate");
    internal static readonly UpdateProductProfile ActiveLegacy = new("ACTIVE_CANDIDATE", "{765DFBBE-AB8C-4849-BB07-126909B0BE96}", "Kermaria VPN", "{DC8ECB43-4619-477E-B9D7-7B55C84C5469}", @"service\Kermaria.Agent.exe", "{EF93E3A4-9C6E-47CC-BB08-C8E9C6B4E843}", @"updater\Kermaria.Update.Service.exe", "KermariaVpnL3ActiveClient", "KermariaVpnL3ActiveUpdate");
    internal static readonly UpdateProductProfile Active = new("ACTIVE_CANDIDATE", "{765DFBBE-AB8C-4849-BB07-126909B0BE96}", "Kermaria VPN", "{960B541F-208A-4D19-94EE-CFE38A38AA6F}", @"service\Kermaria.Agent.exe", "{D0C84544-85F3-414A-8D86-56FCB73AA033}", @"updater\Kermaria.Update.Service.exe", "KermariaVpnTunnel", "KermariaVpnUpdater");
    internal static UpdateProductProfile ActiveForVersion(Version version) => version < new Version(0, 6, 0) ? ActiveLegacy : Active;
    internal static UpdateProductProfile ForMode(string mode) => mode switch { "LAB_ONLY" => Lab, "ACTIVE_CANDIDATE" => Active, _ => throw new InvalidDataException("Profil produit inconnu") };
}
