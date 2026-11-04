using System.IO;
using System.Text.Json;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace Kermaria.Client;

public partial class MainWindow : Window
{
    bool english, busy, closed;
    PilotReply? snapshot;
    PilotProfile[] profiles = [];
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    readonly System.Windows.Forms.NotifyIcon tray = new() { Icon = System.Drawing.SystemIcons.Application, Text = "Kermaria VPN — LAB_ONLY", Visible = true };
    readonly System.Windows.Forms.ToolStripMenuItem trayStatus = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayOpen = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayConnect = new();
    readonly System.Windows.Forms.ToolStripMenuItem trayDisconnect = new();

    public MainWindow()
    {
        InitializeComponent();
        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.AddRange([trayStatus, trayOpen, trayConnect, trayDisconnect]); tray.ContextMenuStrip = menu;
        trayStatus.Enabled = false;
        trayOpen.Click += (_, _) => OpenWindow(); tray.DoubleClick += (_, _) => OpenWindow();
        trayConnect.Click += async (_, _) => await ExecuteAsync(true);
        trayDisconnect.Click += async (_, _) => await ExecuteAsync(false);
        timer.Tick += async (_, _) => await LoadAsync();
        Closed += (_, _) => { closed = true; timer.Stop(); tray.Visible = false; tray.Dispose(); menu.Dispose(); };
        Loaded += async (_, _) => { timer.Start(); await LoadAsync(); };
        Render();
    }
    void OpenWindow() { Show(); WindowState = WindowState.Normal; Activate(); }
    string T(string fr, string en) => english ? en : fr;
    static bool IsUnavailable(Exception ex) => ex is IOException or UnauthorizedAccessException or InvalidDataException or TimeoutException or OperationCanceledException or JsonException or FormatException or System.ComponentModel.Win32Exception or DecoderFallbackException;
    string DisplayState(string state) => state switch
    {
        "Disconnected" => T("Déconnecté", "Disconnected"), "Connecting" => T("Connexion en cours", "Connecting"),
        "Connected" => T("Connecté", "Connected"), "Disconnecting" => T("Déconnexion en cours", "Disconnecting"),
        "Error" => T("Erreur", "Error"), "Quarantine" => T("Quarantaine", "Quarantine"), _ => T("Service indisponible", "Service unavailable")
    };
    void Render()
    {
        var selected = profileList.SelectedItem as PilotProfile;
        var active = profiles.FirstOrDefault(p => p.Id == snapshot?.ProfileId);
        var state = snapshot?.State ?? "Unavailable";
        language.Content = english ? "Français" : "English"; refresh.Content = T("Actualiser", "Refresh");
        profilesTitle.Text = T("Profils autorisés par le service", "Profiles authorized by the service");
        connect.Content = trayConnect.Text = T("Connecter", "Connect"); disconnect.Content = trayDisconnect.Text = T("Déconnecter", "Disconnect");
        trayOpen.Text = T("Ouvrir", "Open"); status.Text = DisplayState(state); trayStatus.Text = status.Text;
        detail.Text = snapshot is null ? T("Service inaccessible ou réponse non vérifiable.", "Service unreachable or response cannot be verified.") :
            T("État observé à ", "State observed at ") + snapshot.ObservedAtUtc.ToLocalTime().ToString("T") + (snapshot.ErrorCode is null ? "" : " — " + snapshot.ErrorCode);
        profileDetail.Text = selected is null ? T("Sélectionnez un profil autorisé.", "Select an authorized profile.") :
            $"{selected.Organization} — {selected.Hub} — {selected.ServerName}:{selected.Port} — {selected.Mac} — {selected.Readiness}";
        if (active is not null && state is "Connecting" or "Connected" or "Disconnecting")
            profileDetail.Text += "\n" + T("Session réelle : ", "Actual session: ") +
                $"{active.DisplayName} — {active.ServerName}:{active.Port} — {active.Mac}";
        var canConnect = !busy && selected?.Readiness == "ready" && state is "Disconnected" or "Error";
        var canDisconnect = !busy && selected?.Id == snapshot?.ProfileId && snapshot?.SessionId is not null && state is "Connecting" or "Connected";
        connect.IsEnabled = trayConnect.Enabled = canConnect;
        disconnect.IsEnabled = trayDisconnect.Enabled = canDisconnect;
        refresh.IsEnabled = !busy; profileList.IsEnabled = !busy;
    }
    async Task LoadAsync()
    {
        if (busy || closed) return;
        busy = true; Render();
        try
        {
            var list = await PilotControlClient.SendAsync("list");
            var state = await PilotControlClient.SendAsync("status");
            if (list.Result != "accepted" || state.Result != "accepted") throw new InvalidDataException("Access denied");
            var previous = (profileList.SelectedItem as PilotProfile)?.Id;
            profiles = list.Profiles; profileList.ItemsSource = profiles;
            profileList.SelectedItem = profiles.FirstOrDefault(p => p.Id == (state.ProfileId ?? previous));
            snapshot = state;
        }
        catch (Exception ex) when (IsUnavailable(ex))
        { snapshot = null; profiles = []; profileList.ItemsSource = profiles; }
        finally { busy = false; if (!closed) Render(); }
    }
    async Task ExecuteAsync(bool connecting)
    {
        if (busy || profileList.SelectedItem is not PilotProfile selected || snapshot is null) return;
        if (connecting && (selected.Readiness != "ready" || snapshot.State is not ("Disconnected" or "Error"))) return;
        if (!connecting && (selected.Id != snapshot.ProfileId || snapshot.SessionId is null || snapshot.State is not ("Connecting" or "Connected"))) return;
        busy = true; Render(); message.Text = "";
        try
        {
            var reply = await PilotControlClient.SendAsync(connecting ? "connect" : "disconnect", selected.Id, Guid.NewGuid(), connecting ? null : snapshot.SessionId);
            if (reply.Result != "accepted") message.Text = T("Commande refusée : ", "Command refused: ") + (reply.ErrorCode ?? reply.Result);
            // Show the server's transitional state while polling for the final state.
            // An accepted command is not a connection or a confirmed revocation.
            else snapshot = reply;
        }
        catch (Exception ex) when (IsUnavailable(ex)) { snapshot = null; message.Text = T("Commande non confirmée.", "Command not confirmed."); }
        finally { busy = false; if (!closed) Render(); }
        await LoadAsync();
    }
    void SelectProfile(object s, SelectionChangedEventArgs e) => Render();
    async void Connect(object s, RoutedEventArgs e) => await ExecuteAsync(true);
    async void Disconnect(object s, RoutedEventArgs e) => await ExecuteAsync(false);
    async void Refresh(object s, RoutedEventArgs e) => await LoadAsync();
    void ChangeLanguage(object s, RoutedEventArgs e) { english = !english; Render(); }

    // Compatibility for the existing read-only inventory API and its tests.
    internal static string TranslateState(string value, bool english) => value switch { "Up" => english ? "Up" : "Actif", "Down" => english ? "Down" : "Inactif", "NotPresent" => english ? "Not present" : "Absent", "Dormant" => english ? "Dormant" : "En veille", "LowerLayerDown" => english ? "Lower layer down" : "Couche inférieure inactive", "Testing" => english ? "Testing" : "En test", _ => english ? "Unknown" : "Inconnu" };
    public static string AgentStatus(bool available, bool english) => available ? (english ? "VPN state unknown" : "État VPN inconnu") : (english ? "Agent unavailable" : "Agent indisponible");
    public static string AgentDetail(bool available, bool english) => available ? (english ? "Read-only inventory received. The service does not observe the VPN engine or driver state." : "Inventaire en lecture seule reçu. Le service ne surveille pas l’état du moteur VPN ni du pilote.") : (english ? "LAB_ONLY service unavailable or its response is invalid." : "Service LAB_ONLY indisponible ou réponse invalide.");
    public static string AgentAdminDetail(bool available, bool english) => available ? (english ? "LAB_ONLY service: read-only inventory. No privileged actions are available." : "Service LAB_ONLY : inventaire en lecture seule. Aucune action privilégiée n’est disponible.") : (english ? "LAB_ONLY service unavailable; inventory is inaccessible. No privileged actions are available." : "Service LAB_ONLY indisponible : inventaire inaccessible. Aucune action privilégiée n’est disponible.");
    public static async Task<AgentSnapshot?> ReadAgentOrUnavailableAsync(Func<Task<AgentSnapshot>> read) { try { return await read(); } catch (Exception ex) when (ex is IOException or InvalidDataException or TimeoutException or OperationCanceledException or JsonException) { return null; } }
}

