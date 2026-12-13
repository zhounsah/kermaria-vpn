using System.IO.Pipes;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32.SafeHandles;
using Kermaria.ServiceProtocol;
using ClientText = Kermaria.L3Active.Client.ClientLanguage;

namespace Kermaria.L3Active.Client;

internal static class ActivePipe
{
    const PipeAccessRights Rights = PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.ReadExtendedAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    static void VerifyServer(NamedPipeClientStream pipe)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid) || pid == 0) throw new IOException("Identité du service inconnue");
        using var query = new ManagementObjectSearcher($"SELECT ProcessId, StartName, State FROM Win32_Service WHERE Name = '{ServiceNames.Supervisor}'");
        using var services = query.Get();
        int count = 0;
        foreach (ManagementObject service in services)
        {
            using (service)
            {
                count++;
                string? account = service["StartName"] as string;
                if (!string.Equals(service["State"] as string, "Running", StringComparison.OrdinalIgnoreCase) || Convert.ToUInt32(service["ProcessId"]) != pid || !(string.Equals(account, "LocalSystem", StringComparison.OrdinalIgnoreCase) || string.Equals(account, @"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase))) throw new IOException("Identité du service non fiable");
            }
        }
        if (count != 1) throw new IOException("Service introuvable");
    }
    static async Task<string> ReadLine(Stream stream, CancellationToken token)
    {
        byte[] buffer = new byte[131073];
        for (int i = 0; i < buffer.Length; i++)
        {
            if (await stream.ReadAsync(buffer.AsMemory(i, 1), token) != 1) throw new EndOfStreamException();
            if (buffer[i] == 10) return new UTF8Encoding(false, true).GetString(buffer, 0, i);
        }
        throw new InvalidDataException("Réponse trop longue");
    }
    internal static async Task<Response> Send(string operation, string? profileId = null, string? protocol = null, ManagedOverrideInput? localOverride = null, ManagedAssignmentInput? assignment = null, ManagedTrafficModeInput? traffic = null, Kermaria.ManagedAdapters.ManagedEnrollmentBundle? enrollment = null, int? layer = null, string? username = null, byte[]? protectedPassword = null, Guid? ethernetAdapter = null, string? expectedProfileHash = null, CommercialProfileImportInput? profileImport = null, DirectEthernetConnection? direct = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(operation is "ReviewDirectEthernetServer" or "ConnectDirectEthernet" or "EnrollManagedMachine" or "ConnectManagedOverrideProfile" or "Connect" or "Disconnect" ? 75 : 10));
        await using var pipe = new NamedPipeClientStream(".", ServiceNames.ControlPipe, Rights, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None);
        await pipe.ConnectAsync(timeout.Token);
        await Task.Run(() => VerifyServer(pipe));
        string challenge = await ReadLine(pipe, timeout.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Défi invalide");
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(ActiveProtocol.Request(operation, challenge, profileId, protocol, localOverride, assignment, traffic, enrollment, layer, username, protectedPassword, ethernetAdapter, expectedProfileHash, profileImport, direct) + "\n"), timeout.Token);
        return ActiveProtocol.Parse(await ReadLine(pipe, timeout.Token), operation);
    }
}

internal sealed partial class ActiveWindow : Window
{
    static readonly Brush Ink = Palette("#182C3A", "#EDF7F7", SystemColors.WindowTextBrush);
    static readonly Brush Muted = Palette("#526975", "#A7C0C7", SystemColors.WindowTextBrush);
    static readonly Brush Accent = Palette("#176D70", "#68CAC1", SystemColors.HighlightBrush);
    static readonly Brush Line = Palette("#DCE7E7", "#345660", SystemColors.WindowTextBrush);
    static readonly Brush Paper = Palette("#FFFFFF", "#101E27", SystemColors.WindowBrush);
    static readonly Brush Canvas = Palette("#F3F7F6", "#0B161D", SystemColors.WindowBrush);
    static Brush Palette(string light, string dark, Brush highContrast) =>
        SystemParameters.HighContrast ? highContrast : Brush(UsesDarkTheme ? dark : light);
    readonly StackPanel content = new();
    readonly TextBlock status = new(), subtitle = new();
    readonly StackPanel navigation = new();
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(5) };
    ClientInfo? info;
    ManagedAdapterInventory? managedInventory;
    string? actualTransport;
    string TransportLabel => currentState == "Connected" ? actualTransport switch
    {
        "quic_udp" => "QUIC/UDP",
        "tls_tcp" => "TLS/TCP",
        "wss_data" => "WSS données",
        "ikev2" => "IKEv2",
        "l2tp_ipsec" => "L2TP/IPsec",
        "wireguard" => "WireGuard",
        "openvpn" => "OpenVPN",
        _ => "Non communiqué par le service"
    } : "Non applicable";
    string currentState = "Unavailable", page = "Connexion", message = "";
    readonly ConnectionSelection connection = new();
    int selectedLayer = 3;
    EthernetAdapter[]? ethernetAdapters;
    bool ethernetInventoryUnavailable;
    Guid? selectedEthernetAdapter;
    bool busy;
    readonly System.Windows.Forms.NotifyIcon trayIcon=new(){Icon=System.Drawing.SystemIcons.Application,Text="Kermaria VPN",Visible=true};
    bool exitRequested;
    DateTimeOffset lastHeartbeat;
    static Brush Brush(string value) => (Brush)new BrushConverter().ConvertFromString(value)!;
    internal ActiveWindow()
    {
        Title = "Kermaria VPN";
        FontFamily = new FontFamily("Segoe UI");
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        advancedView = CreateAdvancedView();
        ConfigureSimpleWindow();
        ConfigureTray();
        Closing += (_, e) => { if (!exitRequested) { e.Cancel = true; Hide(); } };
        timer.Tick += async (_, _) => await Refresh();
        durationTimer.Tick += (_, _) => UpdateDuration();
        Loaded += async (_, _) =>
        {
            Render();
            timer.Start();
            durationTimer.Start();
            if (Environment.GetCommandLineArgs().Contains("--tray", StringComparer.Ordinal)) Hide();
            await Refresh();
        };
        Closed += (_, _) =>
        {
            timer.Stop();
            durationTimer.Stop();
            trayIcon.Visible = false;
            trayIcon.ContextMenuStrip?.Dispose();
            trayIcon.Dispose();
        };
    }
    Grid CreateAdvancedView()
    {
        Background = Canvas; Foreground = Ink;
        var root = new Grid(); root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(224) }); root.ColumnDefinitions.Add(new ColumnDefinition());
        var side = new Border { Background = Brush("#153943"), Padding = new Thickness(22, 30, 18, 24) }; root.Children.Add(side);
        var sidePanel = new DockPanel(); side.Child = sidePanel;
        var brand = new StackPanel { Margin = new Thickness(3, 0, 0, 34) }; DockPanel.SetDock(brand, Dock.Top); sidePanel.Children.Add(brand);
        brand.Children.Add(new TextBlock { Text = "KERMARIA", FontSize = 14, FontWeight = FontWeights.Bold, Foreground = Brush("#A9DCD3"), FontFamily = new FontFamily("Segoe UI") });
        brand.Children.Add(new TextBlock { Text = "VPN", FontSize = 29, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White });
        DockPanel.SetDock(navigation, Dock.Top); sidePanel.Children.Add(navigation);
        var main = new DockPanel { Margin = new Thickness(36, 28, 36, 24) }; Grid.SetColumn(main, 1); root.Children.Add(main);
        var header = new DockPanel { Margin = new Thickness(0, 0, 0, 22) }; DockPanel.SetDock(header, Dock.Top); main.Children.Add(header);
        status.FontSize = 12; status.FontWeight = FontWeights.SemiBold; status.Foreground = Accent; status.HorizontalAlignment = HorizontalAlignment.Right; DockPanel.SetDock(status, Dock.Right); header.Children.Add(status);
        subtitle.Text = ClientText.Text("Mode avancé", "Advanced mode"); subtitle.FontSize = 11; subtitle.FontWeight = FontWeights.Bold; subtitle.Foreground = Muted; header.Children.Add(subtitle);
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = content }; main.Children.Add(scroll);
        return root;
    }
    static TextBlock Text(string text, double size = 14, Brush? color = null, FontWeight? weight = null) => new() { Text = text, FontSize = size, Foreground = color ?? Ink, FontWeight = weight ?? FontWeights.Normal, TextWrapping = TextWrapping.Wrap };
    static Border Card() => new() { Background = Paper, BorderBrush = Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), Padding = new Thickness(22), Margin = new Thickness(0, 0, 0, 14) };
    static string Value(string? value) => string.IsNullOrWhiteSpace(value) ? "Non disponible" : value;
    void Heading(string title, string description)
    {
        content.Children.Add(Text(title, 30, Ink, FontWeights.SemiBold));
        var descriptionText = Text(description, 14, Muted); descriptionText.Margin = new Thickness(0, 6, 0, 24); content.Children.Add(descriptionText);
    }
    StackPanel AddCard(string title, string? description = null)
    {
        var card = Card(); var stack = new StackPanel(); card.Child = stack; content.Children.Add(card);
        var heading = Text(title, 17, Ink, FontWeights.SemiBold); heading.Margin = new Thickness(0, 0, 0, description is null ? 14 : 5); stack.Children.Add(heading);
        if (description is not null) { var d = Text(description, 13, Muted); d.Margin = new Thickness(0, 0, 0, 16); stack.Children.Add(d); }
        return stack;
    }
    static void Row(Panel panel, string label, string value)
    {
        var grid = new Grid { Margin = new Thickness(0, 5, 0, 5) }; grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(190) }); grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.Children.Add(Text(label, 13, Muted)); var v = Text(value, 13, Ink, FontWeights.SemiBold); Grid.SetColumn(v, 1); grid.Children.Add(v); panel.Children.Add(grid);
    }
    static Button Button(string label, bool primary = false) => new() { Content = label, Background = primary ? Accent : Paper, Foreground = primary ? (SystemParameters.HighContrast ? SystemColors.HighlightTextBrush : Palette("#FFFFFF", "#101E27", SystemColors.HighlightTextBrush)) : Ink, BorderBrush = primary ? Accent : Line, BorderThickness = new Thickness(1), Padding = new Thickness(18, 9, 18, 9), Margin = new Thickness(0, 12, 10, 0), Cursor = System.Windows.Input.Cursors.Hand, FontWeight = FontWeights.SemiBold };
    void Render()
    {
        if (advancedMode && !AllowAdvanced) ConfigureSimpleWindow();
        UpdatePresentation();
        if (!advancedMode) return;
        navigation.Children.Clear();
        var simple = Button(ClientLanguage.Text("Mode simple", "Simple mode"));
        simple.Click += (_, _) => { ConfigureSimpleWindow(); Render(); };
        navigation.Children.Add(simple);
        foreach (string name in new[] { "Connexion", "Adaptateurs réseau VPN", "Enrôlement / Identité", "Mises à jour", "Paramètres / Diagnostic" })
        {
            string english = name switch
            {
                "Connexion" => "Connection",
                "Adaptateurs réseau VPN" => "VPN network adapters",
                "Enrôlement / Identité" => "Enrollment and identity",
                "Mises à jour" => "Updates",
                _ => "Settings and diagnostics"
            };
            var nav = new Button { Content = ClientText.Text(name, english), HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 11, 8, 11), Margin = new Thickness(0, 2, 0, 2), Background = page == name ? Brush("#28555C") : Brushes.Transparent, Foreground = page == name ? Brushes.White : Brush("#C0D7D4"), BorderThickness = new Thickness(0), FontSize = 13, Cursor = System.Windows.Input.Cursors.Hand };
            nav.Click += (_, _) =>
            {
                if (name == "Adaptateurs réseau VPN")
                    new ManagedAdaptersWindow(this).ShowDialog();
                else
                {
                    page = name;
                    Render();
                }
            };
            navigation.Children.Add(nav);
        }
        status.Text = "●  " + DisplayState;
        status.Foreground = currentState == "Connected" ? Accent : Muted; content.Children.Clear();
        if (page == "Connexion") Connection(); else if (page == "Enrôlement / Identité") Identity(); else if (page == "Mises à jour") Updates(); else Diagnostics();
    }
    void Connection()
    {
        Heading("Connexion", "Choisissez votre connexion VPN, puis connectez-vous avec votre compte ou votre certificat.");
        var summary = AddCard(DisplayState,
            currentState == "Connected" ? "État communiqué par le service VPN." : "Le serveur, le hub et le protocole sont fournis par le profil de connexion.");

        var available = ConnectionSelection.Choices(info);
        var profile = connection.Selected;
        summary.Children.Add(Text("Connexion VPN", 13, Muted));
        var choices = new ComboBox
        {
            DisplayMemberPath = nameof(ConnectionChoice.Label), ItemsSource = available, MinHeight = 34,
            Margin = new Thickness(0, 5, 0, 12),
            IsEnabled = !busy && PresentationPolicy?.ForcedProfileId is null && available.Length > 0 && CanStartConnection
        };
        choices.SelectedItem = available.FirstOrDefault(choice => choice.Profile.Id == profile?.Id);
        choices.SelectionChanged += async (_, _) =>
        {
            selectedSavedConnection = null;
            connection.Choose(info, (choices.SelectedItem as ConnectionChoice)?.Profile.Id);
            selectedLayer = ConnectionSelection.LayerFor(connection.Selected, selectedLayer);
            message = "";
            Render();
            if (ConnectionSelection.CanChooseLayer(connection.Selected) && selectedLayer == 2 && ethernetAdapters is null)
                await DiscoverEthernet();
        };
        summary.Children.Add(choices);
        var create = Button("Nouvelle connexion", true);
        create.IsEnabled = !busy && AllowDirectConnections && CanStartConnection;
        create.Click += async (_, _) =>
        {
            if (busy) return;
            busy = true;
            try { new DirectEthernetWindow { Owner = this }.ShowDialog(); }
            finally { busy = false; }
            await Refresh();
        };
        summary.Children.Add(create);
        var import = Button("Importer une connexion VPN"); import.IsEnabled = !busy && AllowProfileChanges && CanStartConnection;
        import.Click += async (_, _) => await ImportProfile(); summary.Children.Add(import);
        if (available.Length == 0)
        {
            summary.Children.Add(Text(currentState == "Unavailable"
                ? "Le service local doit être disponible pour lire vos connexions VPN."
                : "Aucune connexion VPN disponible. Créez une connexion avec l’adresse et le hub fournis par votre administrateur.", 13, Muted));
            var refresh = Button("Actualiser les connexions"); refresh.IsEnabled = !busy;
            refresh.Click += async (_, _) => await Refresh(); summary.Children.Add(refresh);
        }
        else if (profile is null)
            summary.Children.Add(Text("Sélectionnez la connexion et vérifiez son serveur avant de continuer.", 13, Muted));
        if (profile is not null)
        {
            Row(summary, "Serveur VPN", Value(profile.Server));
            Row(summary, "Hub", Value(profile.Hub));
            if (!ConnectionSelection.CanStart(profile))
                summary.Children.Add(Text("Le service VPN doit être mis à jour pour vérifier cette connexion avant l’authentification.", 13, Muted));
        }
        if (ConnectionSelection.CanChooseLayer(profile))
        {
            summary.Children.Add(Text("Mode réseau de cette connexion", 13, Muted));
            bool dhcp = profile!.EthernetDhcp;
            var layers = new ComboBox { ItemsSource = dhcp ? new[] { "L2 — Ethernet (DHCP du réseau distant)" } : new[] { "L3 — IP", "L2 — Ethernet" }, SelectedIndex = dhcp || selectedLayer == 3 ? 0 : 1, MinHeight = 34, Margin = new Thickness(0, 5, 0, 12), IsEnabled = !busy && currentState is "Idle" or "Faulted" };
            layers.SelectionChanged += async (_, _) =>
            {
                selectedLayer = dhcp || layers.SelectedIndex == 1 ? 2 : 3;
                Render();
                if (selectedLayer == 2 && ethernetAdapters is null) await DiscoverEthernet();
            };
            summary.Children.Add(layers);
            if (selectedLayer == 2)
            {
                summary.Children.Add(Text("Carte Ethernet VPN — TAP-Windows6 ou Kermaria. Le service vérifie son autorisation lors de la connexion.", 13, Muted));
                var discover = Button("Actualiser les cartes Ethernet"); discover.IsEnabled = !busy && currentState is "Idle" or "Faulted";
                discover.Click += async (_, _) => await DiscoverEthernet(); summary.Children.Add(discover);
                if (ethernetAdapters is { Length: > 0 })
                {
                    var adapterChoices = new ComboBox { ItemsSource = ethernetAdapters, DisplayMemberPath = nameof(EthernetAdapter.Label), SelectedItem = ethernetAdapters.FirstOrDefault(a => a.InterfaceGuid == selectedEthernetAdapter), MinHeight = 34, IsEnabled = !busy && currentState is "Idle" or "Faulted" };
                    adapterChoices.SelectionChanged += (_, _) => { selectedEthernetAdapter = (adapterChoices.SelectedItem as EthernetAdapter)?.InterfaceGuid; Render(); };
                    summary.Children.Add(adapterChoices);
                }
                else if (ethernetAdapters is not null && !ethernetInventoryUnavailable) summary.Children.Add(Text("Aucune carte Ethernet VPN détectée. Installez le composant TAP depuis le Setup Kermaria, puis actualisez les cartes.", 13, Muted));
            }
        }

        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        summary.Children.Add(buttons);
        var connect = Button(ClientText.Text("Connecter", "Connect"), true);
        connect.IsEnabled = !busy && ConnectionSelection.CanStart(profile) &&
            (!ConnectionSelection.CanChooseLayer(profile) || selectedLayer == 3 || selectedEthernetAdapter is not null) &&
            currentState is "Idle" or "Faulted";
        connect.Click += async (_, _) => await Command("Connect");
        buttons.Children.Add(connect);
        var disconnect = Button(ClientText.Text("Déconnecter", "Disconnect"));
        disconnect.IsEnabled = !busy && AllowDisconnect && HasActiveConnection;
        disconnect.Click += async (_, _) => await Command("Disconnect");
        buttons.Children.Add(disconnect);

        if (!string.IsNullOrEmpty(message))
        {
            var note = Text(message, 13, Muted);
            note.Margin = new Thickness(0, 14, 0, 0);
            summary.Children.Add(note);
        }

        var advanced = new Expander { Header = "Détails de la connexion", Margin = new Thickness(0, 4, 0, 14) };
        var details = new StackPanel { Margin = new Thickness(0, 12, 0, 0) }; advanced.Content = details; content.Children.Add(advanced);
        Row(details, "Hub", profile is null ? "Non sélectionné" : Value(profile.Hub));
        Row(details, "Protocole du profil", profile is null ? "Non disponible" : VpnProtocols.Label(profile.Protocol));
        Row(details, "Serveur", Value(profile?.Server));
        Row(details, "Adresse configurée", profile?.EthernetDhcp == true ? "Fournie par le DHCP du réseau distant" : Value(profile?.ConfiguredAddress));
        Row(details, "Authentification", profile?.Authentication switch
        {
            "Kerberos" => "Windows / Kerberos - session Windows actuelle",
            "Certificate" or "MachineCertificate" => "Certificat du poste",
            "DirectoryPassword" => "Compte VPN et mot de passe",
            "CommercialCertificate" => "Certificat client",
            "ProtectedCredentials" => "Compte de laboratoire protégé",
            "WireGuardKey" => "Clé WireGuard autorisée",
            _ => "Non disponible"
        });
        Row(details, "Transport utilisé", TransportLabel);
        if (ConnectionSelection.CanChooseLayer(profile) && selectedLayer == 2)
            Row(details, "Identifiant de la carte", selectedEthernetAdapter?.ToString() ?? "Non sélectionnée");
        var activeAddresses = managedInventory?.Adapters.Where(adapter => adapter.Session == "Connected")
            .SelectMany(adapter => adapter.Addresses).ToArray();
        Row(details, "Adresses VPN actives du poste",
            activeAddresses is { Length: > 0 } ? string.Join(", ", activeAddresses) : "Non communiquées par le service");
        Row(details, "DNS configurés", profile?.DnsServers is { Length: > 0 } dns
            ? string.Join(", ", dns) : "Non disponible");
    }
    void Identity()
    {
        Heading("Enrôlement et identité", "Informations de l’identité de ce poste communiquées par le service.");
        var identity = AddCard("Identité du poste");
        Row(identity, "Poste", Value(info?.DeviceName)); Row(identity, "Enrôlement", info?.EnrollmentState switch { "configured" => "Configuré", "unconfigured" => "Non configuré", _ => "Non disponible" });
        Row(identity, "Certificat", Value(info?.CertificateSubject)); Row(identity, "Expiration", info?.CertificateExpiresAt?.ToLocalTime().ToString("g") ?? "Non disponible");
        Row(identity, "Autorité de certification", Value(info?.CertificateIssuer));
        var attach = Button("Rattacher ce poste à la console", true);
        attach.IsEnabled = !busy;
        attach.Click += async (_, _) => await Enroll();
        identity.Children.Add(attach);
        identity.Children.Add(Text("Importez le fichier d’enrôlement exporté après approbation dans la console. Administrateur local élevé et certificat machine déjà provisionné requis.", 13, Muted));
        if (!string.IsNullOrEmpty(message)) identity.Children.Add(Text(message, 13, Muted));
        var auth = AddCard("Méthodes d’authentification", "Disponibilité déclarée par le service. L’interface ne lance aucune méthode non prise en charge.");
        if (info?.AuthenticationMethods is not { Length: > 0 }) auth.Children.Add(Text("Aucune méthode communiquée.", 13, Muted));
        else foreach (var method in info.AuthenticationMethods) Row(auth, method.Method switch { "Certificate" => "Certificat", "Windows" => "Windows / Kerberos", "Account" => "Compte utilisateur", "Sso" => "SSO par navigateur", _ => method.Method }, (method.Available ? "Disponible" : "Indisponible") + (string.IsNullOrWhiteSpace(method.Detail) ? "" : " — " + method.Detail));
    }
    void Updates()
    {
        Heading("Mises à jour", "État du service de mise à jour de ce poste.");
        var update = AddCard("Service de mise à jour");
        Row(update, "État", info?.UpdaterState switch { "Running" => "En cours d’exécution", "Stopped" => "Arrêté", "NotInstalled" => "Non installé", _ => "Non disponible" });
        Row(update, "Version du produit", Value(info?.ProductVersion)); Row(update, "Nouvelle version", "Information non disponible");
    }
    void Diagnostics()
    {
        Heading("Paramètres et diagnostic", "Consultez les informations remontées par le service local.");
        var diag = AddCard("État du service"); Row(diag, "Connexion", DisplayState); Row(diag, "Poste", Value(info?.DeviceName)); Row(diag, "Version du produit", Value(info?.ProductVersion));
        Row(diag,"Transport utilisé",TransportLabel);
        var services=AddCard("Services Windows","L’état du service, la réponse IPC et le trafic VPN sont des observations distinctes.");
        if(info?.ServicesHealth is {} health) {
            foreach(var service in health.Services)Row(services,service.Name,service.ScmState+(service.IpcResponsive is null?" — IPC non mesuré":service.IpcResponsive.Value?" — IPC joignable":" — IPC indisponible"));
            Row(services,"Trafic du tunnel",health.DataPlaneState=="NotMeasured"?"Non mesuré":health.DataPlaneState);
        }else services.Children.Add(Text("État des services non disponible.",13,Muted));
        var refresh = Button("Actualiser"); refresh.IsEnabled = !busy; refresh.Click += async (_, _) => await Refresh(); diag.Children.Add(refresh);
        var tunnel = Button(ClientText.Text("Observer la session", "Inspect session"));
        tunnel.IsEnabled = !busy && info is not null;
        tunnel.Click += async (_, _) => await InspectSession();
        diag.Children.Add(tunnel);
        AddDesktopSettings();
    }
    async Task InspectSession()
    {
        try
        {
            var reply = await ActivePipe.Send("SessionStatus");
            string description = reply.Result != "accepted" ? ActiveProtocol.ResultLabel(reply.Result)
                : ActiveProtocol.StaleProfileMessage(reply, selectedSavedConnection is null ? connection.Selected?.Id : null) is { } stale ? stale
                : reply is { State: "Connected", Session.Observation: { } observed }
                    ? FormatObservation(observed, reply.Session.UpdatedAt)
                    : ClientText.Text("Le service ne fournit pas d’observation de tunnel pour cette session Windows.",
                        "The service has no tunnel observation for this Windows session.");
            MessageBox.Show(this, description, ClientText.Text("Diagnostic du tunnel", "Tunnel diagnostics"));
        }
        catch (Exception error) when (IsServiceError(error))
        {
            MessageBox.Show(this, ClientText.Text("Impossible de lire la session depuis le service VPN.",
                "Could not read the session from the VPN service."), Title);
        }
    }

    static string FormatObservation(VpnSessionObservation observed, DateTimeOffset at)
    {
        string sent = observed.TxBytes?.ToString("N0") ?? "—";
        string received = observed.RxBytes?.ToString("N0") ?? "—";
        string routes = string.Join(", ", observed.Routes.Take(8).Select(route => route.Prefix));
        string dns = string.Join(", ", observed.DnsServers.Take(8));
        return ClientText.Text(
            $"Observation {at.ToLocalTime():G}\nTransport : {observed.Transport}\nInterface : {observed.InterfaceIndex}\nAdresse : {observed.LocalAddress}\nRoutes : {routes}\nDNS : {dns}\nOctets émis : {sent}\nOctets reçus : {received}",
            $"Observed at {at.ToLocalTime():G}\nTransport: {observed.Transport}\nInterface: {observed.InterfaceIndex}\nAddress: {observed.LocalAddress}\nRoutes: {routes}\nDNS: {dns}\nBytes sent: {sent}\nBytes received: {received}");
    }
    async Task Enroll()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Fichier d’enrôlement Kermaria VPN", Filter = "Enrôlement JSON (*.json)|*.json", CheckFileExists = true };
        if (dialog.ShowDialog(this) != true) return;
        busy = true; message = ""; Render();
        try
        {
            var file = new FileInfo(dialog.FileName);
            if (file.Length is <= 0 or > 4096) throw new InvalidDataException("Fichier d’enrôlement trop volumineux.");
            var bundle = JsonSerializer.Deserialize<Kermaria.ManagedAdapters.ManagedEnrollmentBundle>(await File.ReadAllBytesAsync(file.FullName),
                new JsonSerializerOptions(JsonSerializerDefaults.Web) { UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow })
                ?? throw new InvalidDataException("Fichier d’enrôlement absent.");
            bundle.Validate(DateTimeOffset.UtcNow);
            var response = await ActivePipe.Send("EnrollManagedMachine", enrollment: bundle);
            message = response.Result == "accepted" ? "Enrôlement authentifié enregistré. Les profils autorisés sont en cours de réception." : response.Result == "already_configured" ? "Ce rattachement est déjà configuré. Consultez l’état actuel du canal et des profils." : ActiveProtocol.ResultLabel(response.Result);
        }
        catch (Exception error) when (IsServiceError(error)) { message = "Enrôlement indisponible ou fichier invalide. Vérifiez le service, l’approbation et le certificat machine."; }
        finally { busy = false; Render(); }
        await Refresh();
    }
    async Task ImportProfile()
    {
        if (busy || !AllowProfileChanges) return;
        busy = true; Render();
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                new CommercialProfileImportWindow { Owner = this }.ShowDialog();
            else
            {
                string executable = Environment.ProcessPath ?? throw new IOException("Client introuvable.");
                using var helper = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(executable, "--import-profile")
                { UseShellExecute = true, Verb = "runas", WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden });
                if (helper is null) throw new IOException("Assistant indisponible.");
                await helper.WaitForExitAsync();
            }
        }
        catch (Exception error) when (IsServiceError(error)) { message = "Import non confirmé. L’approbation d’un administrateur local et les services VPN sont nécessaires."; }
        finally { busy = false; Render(); }
        await Refresh();
    }
    async Task Command(string operation, SavedEthernetConnection? direct = null)
    {
        if (busy) return;
        var profile = connection.Selected;
        if (operation == "Disconnect" && !AllowDisconnect) return;
        if (operation == "Connect" && (!CanStartConnection || (direct is null ? !ConnectionSelection.CanStart(profile) : !AllowDirectConnections))) return;
        int? layer = operation == "Connect" && direct is null && ConnectionSelection.CanChooseLayer(profile) ? selectedLayer : null;
        Guid? adapter = layer == 2 ? selectedEthernetAdapter : null;
        if (layer == 2 && adapter is null)
        {
            message = ClientLanguage.Text("La connexion nécessite une carte VPN. Demandez à votre administrateur de vérifier le profil.",
                "This connection needs a VPN adapter. Ask your administrator to check the profile.");
            Render();
            return;
        }
        // Freeze the destination and stop timer refreshes before opening the modal
        // credential prompt. Its nested dispatcher must not retarget the login.
        busy = true; message = ""; Render();
        string? username = null; byte[]? protectedPassword = null;
        try
        {
            if (direct is not null || operation == "Connect" && profile!.Authentication == "DirectoryPassword")
            {
                authenticationPrompt = true;
                Render();
                var target = direct is null ? profile! : DirectCredentialTarget(direct);
                var prompt = new DirectoryCredentialWindow(target, direct?.Username ?? "") { Owner = this };
                if (prompt.ShowDialog() != true) return;
                username = prompt.Username; protectedPassword = prompt.ProtectedPassword;
                authenticationPrompt = false;
            }
            var response = direct is not null
                ? await ActivePipe.Send("ConnectDirectEthernet", username: username, protectedPassword: protectedPassword, direct: direct.Endpoint)
                : await ActivePipe.Send(operation, operation == "Connect" ? profile!.Id : null,
                operation == "Connect" ? profile!.Protocol : null, layer: layer, username: username,
                protectedPassword: protectedPassword, ethernetAdapter: adapter,
                expectedProfileHash: operation == "Connect" ? profile!.ProfileHash : null);
            currentState = response.State; actualTransport = response.Transport;
            if (response.ConnectedAt is { } started) connectedAt = started;
            if (response.Result != "accepted") message = ActiveProtocol.ResultLabel(response.Result);
        }
        catch (Exception e) when (IsServiceError(e)) { Unavailable(e); }
        finally { if (protectedPassword is not null) CryptographicOperations.ZeroMemory(protectedPassword); authenticationPrompt = false; busy = false; Render(); }
        await Refresh();
    }
    async Task DiscoverEthernet()
    {
        if (busy) return; busy = true; Render();
        try
        {
            ethernetAdapters = (await ActivePipe.Send("EthernetAdapters")).EthernetAdapters;
            ethernetInventoryUnavailable = false;
            selectedEthernetAdapter = ConnectionSelection.SelectAdapter(ethernetAdapters, selectedEthernetAdapter);
            if (message == "Inventaire Ethernet indisponible. Actualisez les cartes pour réessayer.") message = "";
        }
        catch (Exception e) when (IsServiceError(e)) { ethernetAdapters = []; ethernetInventoryUnavailable = true; selectedEthernetAdapter = null; message = "Inventaire Ethernet indisponible. Actualisez les cartes pour réessayer."; }
        finally { busy = false; Render(); }
    }
    static bool IsServiceError(Exception e) => e is System.Security.SecurityException or IOException or UnauthorizedAccessException or OperationCanceledException or JsonException or InvalidDataException or System.ComponentModel.Win32Exception or ManagementException or System.Runtime.InteropServices.COMException or FormatException or OverflowException;
    void Unavailable(Exception error)
    {
        accessDenied = IsAccessDenied(error);
        managedInventory = null;
        actualTransport = null;
        currentState = "Unavailable";
        info = null;
        connectedAt = null;
        connection.Invalidate();
        ethernetAdapters = null;
        ethernetInventoryUnavailable = false;
        selectedEthernetAdapter = null;
        message = accessDenied ? AccessDeniedMessage : ServiceUnavailableMessage;
    }
    async Task Refresh()
    {
        if (busy) return; busy = true;
        try
        {
            var response = await StartupRefresh.Read(
                () => ActivePipe.Send("ClientInfo"),
                async () => { using var heartbeat = new CancellationTokenSource(TimeSpan.FromSeconds(2)); await LocalServicePipe.Call(ServiceNames.Tray, ServiceNames.TrayPipe, "Heartbeat", null, heartbeat.Token); lastHeartbeat = DateTimeOffset.UtcNow; },
                DateTimeOffset.UtcNow-lastHeartbeat>TimeSpan.FromSeconds(15), IsServiceError);
            accessDenied = false;
            info = response.Info;
            currentState = info?.DetailedState ?? response.State;
            actualTransport = response.Transport;
            managedInventory = response.ManagedAdapters;
            connectedAt = response.ConnectedAt;
            connection.Refresh(info);
            RefreshSavedConnections();
            selectedLayer = ConnectionSelection.LayerFor(connection.Selected, selectedLayer);
            if (response.Result == "policy_unavailable") message = ActiveProtocol.ResultLabel(response.Result);
            else if (message == ServiceUnavailableMessage || message == AccessDeniedMessage || message == ActiveProtocol.ResultLabel("policy_unavailable")) message = "";
            if (response.Result == "accepted" && currentState == "Faulted" && selectedSavedConnection is null && connection.Selected is { } selected)
            {
                // SessionStatus is owner-scoped. A second state/profile check
                // avoids attributing another attempt's failure to this choice.
                try
                {
                    var session = await ActivePipe.Send("SessionStatus");
                    string? stale = selectedSavedConnection is null && connection.Selected?.Id == selected.Id
                        ? ActiveProtocol.StaleProfileMessage(session, selected.Id) : null;
                    if (stale is not null) message = stale;
                    else if (message == ActiveProtocol.StaleProfileMessageForDisplay()) message = "";
                }
                catch (Exception error) when (IsServiceError(error))
                { if (message == ActiveProtocol.StaleProfileMessageForDisplay()) message = ""; }
            }
            else if (message == ActiveProtocol.StaleProfileMessageForDisplay()) message = "";
        }
        catch (Exception e) when (IsServiceError(e)) { Unavailable(e); }
        finally { busy = false; Render(); }
        if (currentState is "Idle" or "Faulted" && ConnectionSelection.CanChooseLayer(connection.Selected) && selectedLayer == 2 && ethernetAdapters is null)
            await DiscoverEthernet();
    }
}
internal static class Program {
    [STAThread] static void Main() {
        if (Environment.GetCommandLineArgs().Skip(1).ToArray() is ["--restore-local-access", var processId])
        {
            Environment.ExitCode = LocalAccessRepair.Run(processId);
            return;
        }
        if (Environment.GetCommandLineArgs().Skip(1).SequenceEqual(new[] { "--import-profile" }))
        {
            using var operatorIdentity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(operatorIdentity).IsInRole(WindowsBuiltInRole.Administrator)) return;
            var importApp = CreateApplication(); new CommercialProfileImportWindow().ShowDialog(); importApp.Shutdown(); return;
        }
        string sid=WindowsIdentity.GetCurrent().User?.Value??throw new UnauthorizedAccessException();
        using var mutex=new Mutex(true,"Local\\KermariaVPN-Client-UI-"+sid,out bool first);
        string eventName="Local\\KermariaVPN-Client-UI-open-"+sid;
        if(!first){try{using var open=EventWaitHandle.OpenExisting(eventName);open.Set();}catch(WaitHandleCannotBeOpenedException){}return;}
        using var signal=new EventWaitHandle(false,EventResetMode.AutoReset,eventName);
        RegisteredWaitHandle? wait=null;
        try{
            var app=CreateApplication();var window=new ActiveWindow();
            wait=ThreadPool.RegisterWaitForSingleObject(signal,(_,_)=>{if(!app.Dispatcher.HasShutdownStarted)app.Dispatcher.BeginInvoke(()=>{window.Show();window.WindowState=WindowState.Normal;window.Activate();});},null,Timeout.Infinite,false);
            app.Run(window);
        }finally{wait?.Unregister(null);mutex.ReleaseMutex();}
    }

    static Application CreateApplication()
    {
        var app = new Application();
        string theme = SystemParameters.HighContrast ? "HC" : ActiveWindow.UsesDarkTheme ? "Dark" : "Light";
        app.Resources.MergedDictionaries.Add(new ResourceDictionary
        {
            Source = new Uri($"pack://application:,,,/PresentationFramework.Fluent;component/Themes/Fluent.{theme}.xaml")
        });
        return app;
    }
}
