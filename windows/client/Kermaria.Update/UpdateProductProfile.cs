namespace Kermaria.Update;
internal sealed record UpdateProductProfile(string Mode, string UpgradeCode, string InstallDirectory,
    string AgentComponent, string AgentRelativePath, string UpdaterComponent, string UpdaterRelativePath,
    string AgentService, string UpdaterService)
{
    internal static readonly UpdateProductProfile Lab = new("LAB_ONLY", "{C31B33D4-78D9-4AAB-9850-59D24D32BE28}", "Kermaria VPN LAB_ONLY", "{C54D68C6-BDCA-480E-A5C4-B43CF356317A}", @"agent\Kermaria.Agent.exe", "{552BAA42-04A7-4316-9E39-C4F065F2B625}", @"updater\Kermaria.Update.Service.exe", "KermariaVpnLabAgent", "KermariaVpnUpdate");
    internal static readonly UpdateProductProfile Active = new("ACTIVE_CANDIDATE", "{765DFBBE-AB8C-4849-BB07-126909B0BE96}", "Kermaria VPN Client L3 actif", "{B97100DD-6EB3-4207-B337-9E45E7BC723A}", @"service\Kermaria.Agent.exe", "{44952C68-3376-472A-AC27-0E3BA52C5681}", @"updater\Kermaria.Update.Service.exe", "KermariaVpnL3ActiveClient", "KermariaVpnL3ActiveUpdate");
    internal static UpdateProductProfile ForMode(string mode) => mode switch { "LAB_ONLY" => Lab, "ACTIVE_CANDIDATE" => Active, _ => throw new InvalidDataException("Profil produit inconnu") };
}
