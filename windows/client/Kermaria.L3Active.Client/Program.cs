using System.IO;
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
    internal static async Task<Response> Send(string operation, string? profileId = null, string? protocol = null, ManagedOverrideInput? localOverride = null, ManagedAssignmentInput? assignment = null, ManagedTrafficModeInput? traffic = null, Kermaria.ManagedAdapters.ManagedEnrollmentBundle? enrollment = null, int? layer = null, string? username = null, byte[]? protectedPassword = null, Guid? ethernetAdapter = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(operation is "EnrollManagedMachine" or "ConnectManagedOverrideProfile" or "Connect" or "Disconnect" ? 75 : 10));
        await using var pipe = new NamedPipeClientStream(".", ServiceNames.ControlPipe, Rights, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None);
        await pipe.ConnectAsync(timeout.Token);
        await Task.Run(() => VerifyServer(pipe));
        string challenge = await ReadLine(pipe, timeout.Token);
        if (challenge.Length != 64 || !challenge.All(Uri.IsHexDigit)) throw new InvalidDataException("Défi invalide");
        await pipe.WriteAsync(Encoding.UTF8.GetBytes(ActiveProtocol.Request(operation, challenge, profileId, protocol, localOverride, assignment, traffic, enrollment, layer, username, protectedPassword, ethernetAdapter) + "\n"), timeout.Token);
        return ActiveProtocol.Parse(await ReadLine(pipe, timeout.Token), operation);
    }
}

internal sealed class ActiveWindow : Window
{
    static readonly Brush Ink = Brush("#182C3A"), Muted = Brush("#627582"), Accent = Brush("#176D70"), Line = Brush("#DCE7E7"), Paper = Brushes.White;
    readonly StackPanel content = new();
    readonly TextBlock status = new(), subtitle = new();
    readonly StackPanel navigation = new();
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(5) };
    ClientInfo? info;
    ManagedAdapterInventory? managedInventory;
    string? actualTransport;
    string TransportLabel => currentState=="Connected" ? actualTransport switch {"quic_udp"=>"QUIC/UDP","tls_tcp"=>"TLS/TCP","wss_data"=>"WSS données","ikev2"=>"IKEv2","l2tp_ipsec"=>"L2TP/IPsec","wireguard"=>"WireGuard",_=>"Non communiqué par le service"}:"Non applicable";
    string currentState = "Unavailable", page = "Connexion", selectedHub = "", selectedId = "", selectedProtocol = VpnProtocols.Kermaria, message = "";
    int selectedLayer = 3;
    EthernetAdapter[]? ethernetAdapters;
    Guid? selectedEthernetAdapter;
    bool busy;
    readonly System.Windows.Forms.NotifyIcon trayIcon=new(){Icon=System.Drawing.SystemIcons.Application,Text="Kermaria VPN",Visible=true};
    bool exitRequested;
    DateTimeOffset lastHeartbeat;
    static Brush Brush(string value) => (Brush)new BrushConverter().ConvertFromString(value)!;
    internal ActiveWindow()
    {
        Title = "Kermaria VPN"; Width = 1050; Height = 720; MinWidth = 760; MinHeight = 560; Background = Brush("#F3F7F6"); FontFamily = new FontFamily("Segoe UI"); Foreground = Ink;
        var root = new Grid(); root.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(224) }); root.ColumnDefinitions.Add(new ColumnDefinition()); Content = root;
        var side = new Border { Background = Brush("#153943"), Padding = new Thickness(22, 30, 18, 24) }; root.Children.Add(side);
        var sidePanel = new DockPanel(); side.Child = sidePanel;
        var brand = new StackPanel { Margin = new Thickness(3, 0, 0, 34) }; DockPanel.SetDock(brand, Dock.Top); sidePanel.Children.Add(brand);
        brand.Children.Add(new TextBlock { Text = "KERMARIA", FontSize = 14, FontWeight = FontWeights.Bold, Foreground = Brush("#A9DCD3"), FontFamily = new FontFamily("Segoe UI") });
        brand.Children.Add(new TextBlock { Text = "VPN", FontSize = 29, FontWeight = FontWeights.SemiBold, Foreground = Brushes.White });
        DockPanel.SetDock(navigation, Dock.Top); sidePanel.Children.Add(navigation);
        var footer = new TextBlock { Text = "Votre espace de connexion", Foreground = Brush("#ACCCC9"), FontSize = 12, VerticalAlignment = VerticalAlignment.Bottom, TextWrapping = TextWrapping.Wrap }; sidePanel.Children.Add(footer);
        var main = new DockPanel { Margin = new Thickness(36, 28, 36, 24) }; Grid.SetColumn(main, 1); root.Children.Add(main);
        var header = new DockPanel { Margin = new Thickness(0, 0, 0, 22) }; DockPanel.SetDock(header, Dock.Top); main.Children.Add(header);
        status.FontSize = 12; status.FontWeight = FontWeights.SemiBold; status.Foreground = Accent; status.HorizontalAlignment = HorizontalAlignment.Right; DockPanel.SetDock(status, Dock.Right); header.Children.Add(status);
        subtitle.Text = "ESPACE PERSONNEL"; subtitle.FontSize = 11; subtitle.FontWeight = FontWeights.Bold; subtitle.Foreground = Muted; header.Children.Add(subtitle);
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled, Content = content }; main.Children.Add(scroll);
        var menu=new System.Windows.Forms.ContextMenuStrip();menu.Items.Add("Ouvrir",null,(_,_)=>{Show();WindowState=WindowState.Normal;Activate();});menu.Items.Add("Quitter",null,(_,_)=>{exitRequested=true;Close();});trayIcon.ContextMenuStrip=menu;
        trayIcon.DoubleClick+=(_,_)=>{Show();WindowState=WindowState.Normal;Activate();};
        Closing+=(_,e)=>{if(!exitRequested){e.Cancel=true;Hide();}};
        timer.Tick += async (_, _) => await Refresh(); Loaded += async (_, _) => { Render(); timer.Start();if(Environment.GetCommandLineArgs().Contains("--tray",StringComparer.Ordinal))Hide();await Refresh(); }; Closed += (_, _) => {timer.Stop();trayIcon.Visible=false;trayIcon.Dispose();menu.Dispose();};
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
    static Button Button(string label, bool primary = false) => new() { Content = label, Background = primary ? Accent : Brushes.White, Foreground = primary ? Brushes.White : Ink, BorderBrush = primary ? Accent : Line, BorderThickness = new Thickness(1), Padding = new Thickness(18, 9, 18, 9), Margin = new Thickness(0, 12, 10, 0), Cursor = System.Windows.Input.Cursors.Hand, FontWeight = FontWeights.SemiBold };
    void Render()
    {
        navigation.Children.Clear();
        foreach (string name in new[] { "Connexion", "Adaptateurs réseau VPN", "Enrôlement / Identité", "Mises à jour", "Paramètres / Diagnostic" })
        {
            var nav = new Button { Content = name, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(12, 11, 8, 11), Margin = new Thickness(0, 2, 0, 2), Background = page == name ? Brush("#28555C") : Brushes.Transparent, Foreground = page == name ? Brushes.White : Brush("#C0D7D4"), BorderThickness = new Thickness(0), FontSize = 13, Cursor = System.Windows.Input.Cursors.Hand };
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
        status.Text = currentState == "Unavailable" ? "●  SERVICE INDISPONIBLE" : "●  " + ActiveProtocol.StateLabel(currentState).ToUpperInvariant();
        status.Foreground = currentState == "Connected" ? Accent : Muted; content.Children.Clear();
        if (page == "Connexion") Connection(); else if (page == "Enrôlement / Identité") Identity(); else if (page == "Mises à jour") Updates(); else Diagnostics();
    }
    void Connection()
    {
        Heading("Connexion", "Choisissez le hub et UN protocole pour cette connexion. Tous les hubs acceptent les mêmes protocoles.");
        var summary = AddCard(currentState == "Unavailable" ? "Service indisponible" : ActiveProtocol.StateLabel(currentState),
            currentState == "Connected" ? "État communiqué par le service VPN." : "Les protocoles sont globaux. Une seule connexion utilise un seul protocole, sous réserve du profil client.");

        summary.Children.Add(Text("Hub VPN", 13, Muted));
        var hubs = HubSelection.Hubs(info);
        var hubChoices = new ComboBox
        {
            DisplayMemberPath = nameof(HubChoice.Name), ItemsSource = hubs, MinHeight = 34,
            Margin = new Thickness(0, 5, 0, 12), IsEnabled = !busy && currentState is "Idle" or "Faulted"
        };
        hubChoices.SelectedItem = hubs.FirstOrDefault(hub => hub.Key == selectedHub);
        hubChoices.SelectionChanged += (_, _) =>
        {
            selectedHub = (hubChoices.SelectedItem as HubChoice)?.Key ?? "";
            selectedId = "";
            message = "";
            Render();
        };
        summary.Children.Add(hubChoices);

        var hubProfiles = HubSelection.Profiles(info, selectedHub);
        var globalProtocols = HubSelection.Protocols(info);
        if (hubs.Length == 0)
            summary.Children.Add(Text("Aucun hub n'a été fourni par le service. Actualisez la configuration signée depuis la console Web.", 13, Muted));
        else if (string.IsNullOrEmpty(selectedHub))
            summary.Children.Add(Text("Sélectionnez le hub auquel vous souhaitez accéder.", 13, Muted));

        summary.Children.Add(Text("Protocole de cette connexion (global)", 13, Muted));
        var protocolChoices = new ComboBox
        {
            DisplayMemberPath = "Label", ItemsSource = globalProtocols, MinHeight = 34,
            Margin = new Thickness(0, 5, 0, 12),
            IsEnabled = !busy && currentState is "Idle" or "Faulted"
        };
        protocolChoices.SelectedItem = globalProtocols.FirstOrDefault(protocol => protocol.Id == selectedProtocol);
        protocolChoices.SelectionChanged += (_, _) =>
        {
            selectedProtocol = (protocolChoices.SelectedItem as VpnProtocolInfo)?.Id ?? "";
            selectedId = "";
            message = "";
            Render();
        };
        summary.Children.Add(protocolChoices);
        if (globalProtocols.Length == 0)
            summary.Children.Add(Text("Aucun protocole disponible dans le client. Vérifiez les moteurs installés.", 13, Muted));

        var advertised = info?.Protocols?.FirstOrDefault(protocol => protocol.Id == selectedProtocol);
        if (advertised is not null)
            summary.Children.Add(Text(advertised.Detail, 13, Muted));

        var available = hubProfiles.Where(profile => profile.Protocol == selectedProtocol).ToArray();
        summary.Children.Add(Text("Profil d'accès autorisé", 13, Muted));
        var choices = new ComboBox
        {
            DisplayMemberPath = "Name", ItemsSource = available, MinHeight = 34,
            IsEnabled = !busy && available.Length > 0 && currentState is "Idle" or "Faulted"
        };
        choices.SelectedItem = available.FirstOrDefault(profile => profile.Id == selectedId);
        choices.SelectionChanged += (_, _) =>
        {
            selectedId = (choices.SelectedItem as ClientProfile)?.Id ?? "";
            message = "";
            Render();
        };
        summary.Children.Add(choices);
        if (selectedProtocol == VpnProtocols.Kermaria)
        {
            summary.Children.Add(Text("Mode réseau de cette connexion", 13, Muted));
            var layers = new ComboBox { ItemsSource = new[] { "L3 — IP", "L2 — Ethernet" }, SelectedIndex = selectedLayer == 3 ? 0 : 1, MinHeight = 34, Margin = new Thickness(0, 5, 0, 12), IsEnabled = !busy && currentState is "Idle" or "Faulted" };
            layers.SelectionChanged += (_, _) => { selectedLayer = layers.SelectedIndex == 1 ? 2 : 3; Render(); };
            summary.Children.Add(layers);
            if (selectedLayer == 2)
            {
                summary.Children.Add(Text("Sélectionnez un adaptateur Kermaria déjà installé et autorisé pour ce profil.", 13, Muted));
                var discover = Button("Rechercher les adaptateurs Ethernet"); discover.IsEnabled = !busy && currentState is "Idle" or "Faulted";
                discover.Click += async (_, _) => await DiscoverEthernet(); summary.Children.Add(discover);
                if (ethernetAdapters is { Length: > 0 })
                {
                    var adapterChoices = new ComboBox { ItemsSource = ethernetAdapters, DisplayMemberPath = nameof(EthernetAdapter.InterfaceGuid), SelectedItem = ethernetAdapters.FirstOrDefault(a => a.InterfaceGuid == selectedEthernetAdapter), MinHeight = 34 };
                    adapterChoices.SelectionChanged += (_, _) => { selectedEthernetAdapter = (adapterChoices.SelectedItem as EthernetAdapter)?.InterfaceGuid; Render(); };
                    summary.Children.Add(adapterChoices);
                }
                else if (ethernetAdapters is not null) summary.Children.Add(Text("Aucun adaptateur Kermaria détecté.", 13, Muted));
                if (available.FirstOrDefault(p => p.Id == selectedId)?.Authentication is not ("DirectoryPassword" or "CommercialCertificate")) summary.Children.Add(Text("L2 nécessite un profil VPN compatible.", 13, Muted));
            }
        }
        if (!string.IsNullOrEmpty(selectedHub) && !string.IsNullOrEmpty(selectedProtocol) && available.Length == 0)
            summary.Children.Add(Text("Aucun profil installé pour ce protocole et ce hub sur ce poste. Cela ne signifie pas que le hub refuse le protocole : configurez un profil client.", 13, Muted));

        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        summary.Children.Add(buttons);
        var connect = Button("Connecter", true);
        connect.IsEnabled = !busy && (selectedProtocol != VpnProtocols.Kermaria || selectedLayer == 3 || selectedEthernetAdapter is not null && (available.FirstOrDefault(p => p.Id == selectedId)?.Authentication is "DirectoryPassword" or "CommercialCertificate")) && HubSelection.CanConnect(info, selectedHub, selectedId, selectedProtocol) &&
            currentState is "Idle" or "Faulted";
        connect.Click += async (_, _) => await Command("Connect");
        buttons.Children.Add(connect);
        var disconnect = Button("Déconnecter");
        disconnect.IsEnabled = !busy && currentState is "Connecting" or "Connected";
        disconnect.Click += async (_, _) => await Command("Disconnect");
        buttons.Children.Add(disconnect);

        if (!string.IsNullOrEmpty(message))
        {
            var note = Text(message, 13, Muted);
            note.Margin = new Thickness(0, 14, 0, 0);
            summary.Children.Add(note);
        }

        var profile = available.FirstOrDefault(p => p.Id == selectedId);
        var details = AddCard("Profil de connexion");
        Row(details, "Hub", profile is null ? "Non sélectionné" : Value(profile.Hub));
        Row(details, "Protocole du profil", profile is null ? "Non disponible" : VpnProtocols.Label(profile.Protocol));
        Row(details, "Serveur", Value(profile?.Server));
        Row(details, "Adresse configurée", Value(profile?.ConfiguredAddress));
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
        var diag = AddCard("État du service"); Row(diag, "Connexion", currentState == "Unavailable" ? "Service indisponible" : ActiveProtocol.StateLabel(currentState)); Row(diag, "Poste", Value(info?.DeviceName)); Row(diag, "Version du produit", Value(info?.ProductVersion));
        Row(diag,"Transport utilisé",TransportLabel);
        var services=AddCard("Services Windows","L’état du service, la réponse IPC et le trafic VPN sont des observations distinctes.");
        if(info?.ServicesHealth is {} health) {
            foreach(var service in health.Services)Row(services,service.Name,service.ScmState+(service.IpcResponsive is null?" — IPC non mesuré":service.IpcResponsive.Value?" — IPC joignable":" — IPC indisponible"));
            Row(services,"Trafic du tunnel",health.DataPlaneState=="NotMeasured"?"Non mesuré":health.DataPlaneState);
        }else services.Children.Add(Text("État des services non disponible.",13,Muted));
        var refresh = Button("Actualiser"); refresh.IsEnabled = !busy; refresh.Click += async (_, _) => await Refresh(); diag.Children.Add(refresh);
        var settings = AddCard("Paramètres"); settings.Children.Add(Text("Aucun paramètre modifiable n’est exposé par le service.", 13, Muted));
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
            message = response.Result == "accepted" ? "Enrôlement authentifié enregistré. Les profils autorisés sont en cours de réception." : response.Result == "already_configured" ? "Ce rattachement est déjà configuré. Consultez l’état actuel du canal et des profils." : "Enrôlement refusé. Vérifiez l’approbation, le certificat et les droits administrateur.";
        }
        catch (Exception error) when (IsServiceError(error)) { message = "Enrôlement indisponible ou fichier invalide. Vérifiez le service, l’approbation et le certificat machine."; }
        finally { busy = false; Render(); }
        await Refresh();
    }
    async Task Command(string operation)
    {
        if (busy) return;
        string? username = null; byte[]? protectedPassword = null;
        if (operation == "Connect" && info?.Profiles.FirstOrDefault(p => p.Id == selectedId)?.Authentication == "DirectoryPassword")
        {
            var prompt = new DirectoryCredentialWindow { Owner = this };
            if (prompt.ShowDialog() != true) return;
            username = prompt.Username; protectedPassword = prompt.ProtectedPassword;
        }
        busy = true; message = ""; Render();
        try { var response = await ActivePipe.Send(operation, operation == "Connect" ? selectedId : null, operation == "Connect" && info?.Protocols is not null ? selectedProtocol : null, layer: operation == "Connect" && selectedProtocol == VpnProtocols.Kermaria && (username is not null || info?.Profiles.FirstOrDefault(p => p.Id == selectedId)?.Authentication == "CommercialCertificate") ? selectedLayer : null, username: username, protectedPassword: protectedPassword, ethernetAdapter: operation == "Connect" && selectedProtocol == VpnProtocols.Kermaria && selectedLayer == 2 ? selectedEthernetAdapter : null); currentState = response.State; actualTransport=response.Transport; if (response.Result != "accepted") message = ActiveProtocol.ResultLabel(response.Result); }
        catch (Exception e) when (IsServiceError(e)) { Unavailable(); }
        finally { if (protectedPassword is not null) CryptographicOperations.ZeroMemory(protectedPassword); busy = false; Render(); }
        await Refresh();
    }
    async Task DiscoverEthernet()
    {
        if (busy) return; busy = true; Render();
        try { ethernetAdapters = (await ActivePipe.Send("EthernetAdapters")).EthernetAdapters; if (!ethernetAdapters!.Any(a => a.InterfaceGuid == selectedEthernetAdapter)) selectedEthernetAdapter = null; }
        catch (Exception e) when (IsServiceError(e)) { ethernetAdapters = null; message = "Inventaire Ethernet indisponible."; }
        finally { busy = false; Render(); }
    }
    static bool IsServiceError(Exception e) => e is IOException or UnauthorizedAccessException or OperationCanceledException or JsonException or InvalidDataException or System.ComponentModel.Win32Exception or ManagementException or System.Runtime.InteropServices.COMException or FormatException or OverflowException;
    void Unavailable() { managedInventory=null; actualTransport=null; currentState = "Unavailable"; info = null; selectedId = ""; message = "Impossible de lire les informations du service local."; }
    async Task Refresh()
    {
        if (busy) return; busy = true;
        try
        {
            var response = await StartupRefresh.Read(
                () => ActivePipe.Send("ClientInfo"),
                async () => { using var heartbeat = new CancellationTokenSource(TimeSpan.FromSeconds(2)); await LocalServicePipe.Call(ServiceNames.Tray, ServiceNames.TrayPipe, "Heartbeat", null, heartbeat.Token); lastHeartbeat = DateTimeOffset.UtcNow; },
                DateTimeOffset.UtcNow-lastHeartbeat>TimeSpan.FromSeconds(15), IsServiceError);
            info = response.Info!; currentState = response.State; actualTransport=response.Transport; managedInventory=response.ManagedAdapters;
            var hubs = HubSelection.Hubs(info);
            if (!hubs.Any(hub => hub.Key == selectedHub))
                selectedHub = hubs.Length == 1 ? hubs[0].Key : "";
            var protocols = HubSelection.Protocols(info);
            if (!protocols.Any(protocol => protocol.Id == selectedProtocol))
                selectedProtocol = protocols.Length == 1 ? protocols[0].Id : "";
            var matching = HubSelection.Profiles(info, selectedHub)
                .Where(profile => profile.Protocol == selectedProtocol).ToArray();
            if (!matching.Any(profile => profile.Id == selectedId))
                selectedId = matching.Length == 1 ? matching[0].Id : "";
            if (message == "Impossible de lire les informations du service local.") message = "";
        }
        catch (Exception e) when (IsServiceError(e)) { Unavailable(); }
        finally { busy = false; Render(); }
    }
}
internal static class Program {
    [STAThread] static void Main() {
        string sid=WindowsIdentity.GetCurrent().User?.Value??throw new UnauthorizedAccessException();
        using var mutex=new Mutex(true,"Local\\KermariaVPN-Client-UI-"+sid,out bool first);
        string eventName="Local\\KermariaVPN-Client-UI-open-"+sid;
        if(!first){try{using var open=EventWaitHandle.OpenExisting(eventName);open.Set();}catch(WaitHandleCannotBeOpenedException){}return;}
        using var signal=new EventWaitHandle(false,EventResetMode.AutoReset,eventName);
        RegisteredWaitHandle? wait=null;
        try{
            var app=new Application();var window=new ActiveWindow();
            wait=ThreadPool.RegisterWaitForSingleObject(signal,(_,_)=>{if(!app.Dispatcher.HasShutdownStarted)app.Dispatcher.BeginInvoke(()=>{window.Show();window.WindowState=WindowState.Normal;window.Activate();});},null,Timeout.Infinite,false);
            app.Run(window);
        }finally{wait?.Unregister(null);mutex.ReleaseMutex();}
    }
}
