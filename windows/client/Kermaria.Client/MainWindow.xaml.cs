using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
namespace Kermaria.Client;
public partial class MainWindow : Window
{
    bool english;
    AgentSnapshot? snapshot;
    readonly bool mockUi = Environment.GetEnvironmentVariable("KVPN_UI_MOCK") == "LAB_ONLY";
    readonly ProfileStore store = new(Environment.GetEnvironmentVariable("KVPN_UI_MOCK") == "LAB_ONLY"
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Kermaria VPN", "UI-MOCK", "profiles.json")
        : ProfileStore.DefaultPath);
    List<VpnProfile> localProfiles = new();
    bool profilesReadable = true;
    readonly System.Windows.Forms.NotifyIcon tray = new() { Icon = System.Drawing.SystemIcons.Application, Text = "Kermaria VPN — LAB_ONLY", Visible = true };
    public MainWindow()
    {
        InitializeComponent();
        if (mockUi) { Title = "Kermaria VPN ÔÇö UI-MOCK / sans tunnel"; modeBadge.Text = "UI-MOCK / donn├®es fictives"; }
        tray.DoubleClick += (_, _) => { Show(); WindowState = WindowState.Normal; Activate(); };
        Closed += (_, _) => tray.Dispose();
        try { localProfiles = store.Load().ToList(); } catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException) { profilesReadable = false; profileMessage.Text = "Lecture des profils impossible : " + ex.Message; }
        if (mockUi && profilesReadable && localProfiles.Count == 0) localProfiles.Add(new VpnProfile("Bureau (d├®mo)", "vpn-bureau.example", "vpn-secours.example", false));
        newProfile.IsEnabled = saveProfile.IsEnabled = deleteProfile.IsEnabled = profilesReadable;
        Render(); Navigate(overviewPanel); Loaded += async (_, _) => await LoadAsync();
    }
    string T(string fr, string en) => english ? en : fr;
    void Render()
    {
        navOverview.Content = T("⌂   Vue d’ensemble", "⌂   Overview"); navProfiles.Content = T("▤   Profils VPN", "▤   VPN profiles"); profilesTitle.Text = T("Profils VPN", "VPN profiles");
        navAdapters.Content = T("▣   Adaptateurs réseau", "▣   Network adapters"); adaptersTitle.Text = T("Adaptateurs réseau", "Network adapters"); navAdmin.Content = T("⚙   Administration", "⚙   Administration"); adminTitle.Text = T("Administration locale", "Local administration");
        language.Content = english ? "Français" : "English"; refresh.Content = T("Actualiser", "Refresh");
        status.Text = mockUi ? T("D├ëMONSTRATION ÔÇö VPN d├®connect├®", "DEMO ÔÇö VPN disconnected") : AgentStatus(snapshot is not null, english);
        detail.Text = mockUi ? T("Donn├®es fictives. Aucun service, pilote ou serveur VPN contact├®.", "Sample data. No VPN service, driver or server contacted.") : AgentDetail(snapshot is not null, english);
        overviewText.Text = T("Les profils locaux sont des paramètres préparatoires. Aucune connexion automatique, route ou modification DNS n’est active.", "Local profiles are preparatory settings. No automatic connection, route or DNS change is active.");
        adminText.Text = mockUi ? T("Mode UI-MOCK local : aucune commande privil├®gi├®e ni connexion r├®seau.", "Local UI-MOCK mode: no privileged commands or network connection.") : AgentAdminDetail(snapshot is not null, english);
        nameLabel.Text = T("Nom du profil", "Profile name"); primaryLabel.Text = T("Serveur principal (nom DNS)", "Primary server (DNS name)"); secondaryLabel.Text = T("Serveur secondaire facultatif (nom DNS)", "Optional secondary server (DNS name)");
        autoConnect.Content = T("Prévoir la connexion automatique (inactive)", "Plan automatic connection (inactive)"); newProfile.Content = T("Nouveau", "New"); saveProfile.Content = T("Enregistrer", "Save"); deleteProfile.Content = T("Supprimer", "Delete");
        adapters.Text = snapshot is null ? T("Inventaire indisponible", "Inventory unavailable") : snapshot.Adapters.Length == 0 ? T("Aucun adaptateur détecté", "No adapters detected") : string.Join("\n", snapshot.Adapters.Select(a => $"{a.Name} — {TranslateState(a.State, english)}"));
        overviewProfilesTitle.Text = T("Profils VPN", "VPN profiles"); overviewAdaptersTitle.Text = T("Inventaire des interfaces", "Interface inventory");
        manageProfiles.Content = T("Gérer les profils", "Manage profiles"); viewAdapters.Content = T("Voir l’inventaire", "View inventory");
        colProfileName.Header = T("Nom", "Name"); colProfileServer.Header = T("Serveur principal", "Primary server"); colProfileBackup.Header = T("Serveur secondaire", "Secondary server");
        colAdapterName.Header = T("Interface", "Interface"); colAdapterState.Header = T("État", "Status");
        profilesEmpty.Text = !profilesReadable ? T("Profils illisibles : consultez l’écran Profils.", "Profiles unreadable: see the Profiles screen.") : localProfiles.Count == 0 ? T("Aucun profil local configuré.", "No local profiles configured.") : T("Paramètres enregistrés localement ; connexion indisponible.", "Settings saved locally; connection unavailable.");
        adaptersEmpty.Text = snapshot is null ? T("Inventaire indisponible : agent arrêté ou inaccessible.", "Inventory unavailable: agent stopped or unreachable.") : snapshot.Adapters.Length == 0 ? T("Aucune interface détectée.", "No interfaces detected.") : T("Interfaces de l’OS en lecture seule ; elles ne sont pas nécessairement des adaptateurs VPN.", "Read-only OS interfaces; these are not necessarily VPN adapters.");
        overviewProfiles.ItemsSource = localProfiles;
        overviewAdapters.ItemsSource = snapshot?.Adapters.Select(a => new AdapterInfo(a.Name, TranslateState(a.State, english))).ToArray();
        profileList.ItemsSource = null; profileList.ItemsSource = localProfiles;
    }
    internal static string TranslateState(string value, bool english) => value switch { "Up" => english ? "Up" : "Actif", "Down" => english ? "Down" : "Inactif", "NotPresent" => english ? "Not present" : "Absent", "Dormant" => english ? "Dormant" : "En veille", "LowerLayerDown" => english ? "Lower layer down" : "Couche inférieure inactive", "Testing" => english ? "Testing" : "En test", _ => english ? "Unknown" : "Inconnu" };
    void Navigate(StackPanel panel) {
        foreach (var p in new[] { overviewPanel, profilesPanel, adaptersPanel, adminPanel }) p.Visibility = p == panel ? Visibility.Visible : Visibility.Collapsed;
        var selected = panel == overviewPanel ? navOverview : panel == profilesPanel ? navProfiles : panel == adaptersPanel ? navAdapters : navAdmin;
        foreach (var button in new[] { navOverview, navProfiles, navAdapters, navAdmin }) { button.Background = button == selected ? System.Windows.Media.Brushes.LightSkyBlue : System.Windows.Media.Brushes.Transparent; button.FontWeight = button == selected ? FontWeights.SemiBold : FontWeights.Normal; }
    }
    void ShowOverview(object s, RoutedEventArgs e) => Navigate(overviewPanel);
    void ShowProfiles(object s, RoutedEventArgs e) => Navigate(profilesPanel);
    void ShowAdapters(object s, RoutedEventArgs e) => Navigate(adaptersPanel);
    void ShowAdmin(object s, RoutedEventArgs e) => Navigate(adminPanel);
    void SelectProfile(object s, SelectionChangedEventArgs e) { if (profileList.SelectedItem is VpnProfile p) { profileName.Text = p.Name; primaryEndpoint.Text = p.PrimaryEndpoint; secondaryEndpoint.Text = p.SecondaryEndpoint; autoConnect.IsChecked = p.AutoConnect; } }
    void NewProfile(object s, RoutedEventArgs e) { profileList.SelectedItem = null; profileName.Clear(); primaryEndpoint.Clear(); secondaryEndpoint.Clear(); autoConnect.IsChecked = false; profileMessage.Text = ""; }
    void SaveProfile(object s, RoutedEventArgs e)
    {
        var next = localProfiles.ToList(); if (profileList.SelectedItem is VpnProfile old) next.Remove(old);
        next.Add(new(profileName.Text.Trim(), primaryEndpoint.Text.Trim(), secondaryEndpoint.Text.Trim(), autoConnect.IsChecked == true));
        try { store.Save(next); localProfiles = next; Render(); profileMessage.Text = T("Profil enregistré localement. Connexion indisponible.", "Profile saved locally. Connection unavailable."); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or JsonException) { profileMessage.Text = T("Enregistrement impossible : ", "Save failed: ") + ex.Message; }
    }
    void DeleteProfile(object s, RoutedEventArgs e)
    {
        if (profileList.SelectedItem is not VpnProfile selected) return;
        var next = localProfiles.Where(p => p != selected).ToList();
        try { store.Save(next); localProfiles = next; Render(); NewProfile(s, e); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { profileMessage.Text = T("Suppression impossible : ", "Delete failed: ") + ex.Message; }
    }
    public static string AgentStatus(bool available, bool english) => available
        ? (english ? "VPN state unknown" : "État VPN inconnu")
        : (english ? "Agent unavailable" : "Agent indisponible");
    public static string AgentDetail(bool available, bool english) => available
        ? (english ? "Read-only inventory received. The service does not observe the VPN engine or driver state." : "Inventaire en lecture seule reçu. Le service ne surveille pas l’état du moteur VPN ni du pilote.")
        : (english ? "LAB_ONLY service unavailable or its response is invalid." : "Service LAB_ONLY indisponible ou réponse invalide.");
    public static string AgentAdminDetail(bool available, bool english) => available
        ? (english ? "LAB_ONLY service: read-only inventory. No privileged actions are available." : "Service LAB_ONLY : inventaire en lecture seule. Aucune action privilégiée n’est disponible.")
        : (english ? "LAB_ONLY service unavailable; inventory is inaccessible. No privileged actions are available." : "Service LAB_ONLY indisponible : inventaire inaccessible. Aucune action privilégiée n’est disponible.");
    public static async Task<AgentSnapshot?> ReadAgentOrUnavailableAsync(Func<Task<AgentSnapshot>> read)
    {
        try { return await read(); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or TimeoutException or OperationCanceledException or JsonException) { return null; }
    }
    async Task LoadAsync() { if (mockUi) { snapshot = new AgentSnapshot("LAB_ONLY", "disconnected", new[] { new AdapterInfo("Kermaria Ethernet (d├®mo)", "Down"), new AdapterInfo("Wi-Fi fictif (d├®mo)", "Up") }); Render(); return; } var wasAvailable = snapshot is not null; snapshot = await ReadAgentOrUnavailableAsync(() => Agent.ReadSnapshotAsync(service: true)); Render(); if (wasAvailable && snapshot is null) { tray.BalloonTipTitle = "Kermaria VPN"; tray.BalloonTipText = T("Agent indisponible", "Agent unavailable"); tray.ShowBalloonTip(3000); } }
    async void Refresh(object sender, RoutedEventArgs e) => await LoadAsync();
    void ChangeLanguage(object sender, RoutedEventArgs e) { english = !english; Render(); }
}



