using System.Windows;
using System.IO;
namespace Kermaria.Client;
public partial class MainWindow : Window
{
    bool english;
    AgentSnapshot? snapshot;
    public MainWindow() { InitializeComponent(); Render(); Loaded += async (_, _) => await LoadAsync(); }
    string T(string fr, string en) => english ? en : fr;
    void Render()
    {
        navOverview.Text = T("Vue d’ensemble", "Overview"); navProfiles.Text = profilesTitle.Text = T("Profils VPN", "VPN profiles");
        navAdapters.Text = adaptersTitle.Text = T("Adaptateurs réseau", "Network adapters");
        language.Content = english ? "Français" : "English"; refresh.Content = T("Actualiser", "Refresh");
        status.Text = snapshot is null ? T("Agent indisponible", "Agent unavailable") : T("VPN non connecté", "VPN not connected");
        detail.Text = snapshot is null ? T("Démarrez l’agent LAB_ONLY avec le même utilisateur.", "Start the LAB_ONLY agent under the same user.") : T("Moteur VPN absent ; aucune connexion n’est établie.", "VPN engine unavailable; no connection is established.");
        profiles.Text = T("Aucun profil Kermaria disponible.", "No Kermaria profiles available.");
        adapters.Text = snapshot is null ? T("Inventaire indisponible", "Inventory unavailable") : snapshot.Adapters.Length == 0 ? T("Aucun adaptateur détecté", "No adapters detected") : string.Join("\n", snapshot.Adapters.Select(a => $"{a.Name} — {TranslateState(a.State, english)}"));
    }
    internal static string TranslateState(string value, bool english) => value switch
    {
        "Up" => english ? "Up" : "Actif", "Down" => english ? "Down" : "Inactif",
        "NotPresent" => english ? "Not present" : "Absent", "Dormant" => english ? "Dormant" : "En veille",
        "LowerLayerDown" => english ? "Lower layer down" : "Couche inférieure inactive",
        "Testing" => english ? "Testing" : "En test", _ => english ? "Unknown" : "Inconnu"
    };
    async Task LoadAsync() { try { snapshot = await Agent.ReadSnapshotAsync(); } catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or System.Text.Json.JsonException) { snapshot = null; } Render(); }
    async void Refresh(object sender, RoutedEventArgs e) => await LoadAsync();
    void ChangeLanguage(object sender, RoutedEventArgs e) { english = !english; Render(); }
}
