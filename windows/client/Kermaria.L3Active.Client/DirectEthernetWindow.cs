using System;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using Kermaria.ServiceProtocol;

namespace Kermaria.L3Active.Client;

internal sealed class DirectEthernetWindow : Window
{
    private sealed record TransportChoice(Guid? InterfaceId, string Label);

    private readonly TextBox server = new() { MaxLength = 253, Margin = new Thickness(0, 4, 0, 12) };
    private readonly TextBox name = new() { MaxLength = 100, Margin = new Thickness(0, 4, 0, 12) };
    private readonly TextBox port = new() { Text = "443", MaxLength = 5, Margin = new Thickness(0, 4, 0, 12) };
    private readonly TextBox hub = new() { MaxLength = 64, Margin = new Thickness(0, 4, 0, 12) };
    private readonly ComboBox adapters = new() { Margin = new Thickness(0, 4, 0, 8), DisplayMemberPath = "Label" };
    private readonly ComboBox transport = new() { Margin = new Thickness(0, 4, 0, 12), DisplayMemberPath = nameof(TransportChoice.Label) };
    private readonly CheckBox advanced = new() { Content = "Mode avancé · associer une carte TAP à cette connexion" };
    private readonly StackPanel adapterChoice = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
    private readonly TextBlock inventory = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) };
    private readonly TextBlock status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0) };
    private readonly StackPanel form = new();
    private readonly ComboBox saved = new() { DisplayMemberPath = nameof(SavedEthernetConnection.Name), Margin = new Thickness(0, 4, 0, 12) };
    private readonly CheckBox remember = new() { Content = "Mémoriser la connexion et le nom du compte", IsChecked = true };
    private readonly StackPanel reviewPanel = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 16, 0, 0) };
    private readonly TextBlock identity = new() { TextWrapping = TextWrapping.Wrap };
    private readonly CheckBox approve = new() { Content = "Je confirme l’identité de ce serveur.", Margin = new Thickness(0, 12, 0, 0) };
    private readonly Button refresh = new() { Content = "Actualiser les cartes", Padding = new Thickness(10, 4, 10, 4), HorizontalAlignment = HorizontalAlignment.Left };
    private readonly Button verify = new() { Content = "Vérifier le serveur", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0), IsDefault = true };
    private readonly Button modify = new() { Content = "Modifier", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed };
    private readonly Button connect = new() { Content = "Continuer", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed };
    private readonly Button cancel = new() { Content = "Annuler", IsCancel = true, Padding = new Thickness(12, 6, 12, 6) };
    private readonly Func<string, DirectEthernetConnection?, Task<Response>> inspect;
    private DirectEthernetConnection? request;
    private DirectServerIdentity? reviewed;
    private bool busy;
    private SavedEthernetConnection? previous;

    internal DirectEthernetWindow(Func<string, DirectEthernetConnection?, Task<Response>>? inspect = null)
    {
        this.inspect = inspect ?? ((operation, target) => ActivePipe.Send(operation, direct: target));
        Title = "Connexion Ethernet directe"; Width = 620; Height = 690; MinWidth = 500; MinHeight = 480;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Background = Brushes.White;
        var root = new DockPanel { Margin = new Thickness(20) }; Content = root;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(buttons, Dock.Bottom); root.Children.Add(buttons);
        buttons.Children.Add(cancel); buttons.Children.Add(modify); buttons.Children.Add(verify); buttons.Children.Add(connect);
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        root.Children.Add(scroll);
        var panel = new StackPanel(); scroll.Content = panel;
        panel.Children.Add(new TextBlock { Text = "Connexion Ethernet directe", FontSize = 22, FontWeight = FontWeights.SemiBold, Foreground = new SolidColorBrush((Color)ColorConverter.ConvertFromString("#182C3A")), Margin = new Thickness(0, 0, 0, 8) });
        panel.Children.Add(form);
        form.Children.Add(new TextBlock { Text = "Connexions enregistrées" }); form.Children.Add(saved);
        var startNew = new Button { Content = "Nouvelle saisie", HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 12) };
        form.Children.Add(startNew);
        form.Children.Add(new TextBlock { Text = "Nom de la connexion" }); form.Children.Add(name);
        form.Children.Add(new TextBlock { Text = "Serveur DNS ou adresse IP" }); form.Children.Add(server);
        form.Children.Add(new TextBlock { Text = "Port" }); form.Children.Add(port);
        form.Children.Add(new TextBlock { Text = "Hub" }); form.Children.Add(hub);
        form.Children.Add(new TextBlock { Text = "Interface de transport vers le serveur" }); form.Children.Add(transport);
        AutomationProperties.SetName(transport, "Interface de transport vers le serveur");
        transport.ItemsSource = new[] { new TransportChoice(null, "Automatique") };
        transport.SelectedIndex = 0;
        form.Children.Add(new TextBlock { Text = @"Compte Active Directory ou compte du hub (local\identifiant).", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) });
        form.Children.Add(advanced);
        adapterChoice.Children.Add(new TextBlock { Text = "Carte TAP pour ce hub" });
        adapterChoice.Children.Add(adapters);
        form.Children.Add(adapterChoice);
        form.Children.Add(inventory); form.Children.Add(refresh); form.Children.Add(remember);
        panel.Children.Add(reviewPanel);
        reviewPanel.Children.Add(new TextBlock { Text = "Identité du serveur", FontSize = 16, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 8) });
        reviewPanel.Children.Add(identity);
        reviewPanel.Children.Add(new TextBlock { Text = "Vérifiez ces informations auprès de votre administrateur avant de confirmer.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) });
        reviewPanel.Children.Add(approve); panel.Children.Add(status);
        Loaded += async (_, _) =>
        {
            try { saved.ItemsSource = SavedEthernetConnections.Load(); }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { inventory.Text = "Impossible de lire les connexions mémorisées."; }
            await LoadAdaptersAsync();
        };
        saved.SelectionChanged += (_, _) =>
        {
            if (saved.SelectedItem is not SavedEthernetConnection profile) return;
            previous = profile;
            name.Text = profile.Name;
            server.Text = profile.Endpoint.Server; port.Text = profile.Endpoint.Port.ToString(); hub.Text = profile.Endpoint.Hub;
            advanced.IsChecked = profile.Endpoint.Adapter is not null;
            adapters.SelectedItem = adapters.Items.OfType<EthernetAdapter>().FirstOrDefault(card => card.InterfaceGuid == profile.Endpoint.Adapter);
            LoadTransportInterfaces(profile.Endpoint.TransportInterface);
        };
        startNew.Click += (_, _) =>
        {
            saved.SelectedIndex = -1; previous = null; name.Clear(); server.Clear(); hub.Clear(); port.Text = "443";
            advanced.IsChecked = false;
            adapters.SelectedIndex = adapters.Items.Count == 1 ? 0 : -1;
            LoadTransportInterfaces(null);
        };
        advanced.Checked += (_, _) => UpdateAdapterControls();
        advanced.Unchecked += (_, _) => UpdateAdapterControls();
        refresh.Click += async (_, _) => await LoadAdaptersAsync();
        verify.Click += async (_, _) => await ReviewAsync();
        modify.Click += (_, _) => ResetReview();
        connect.Click += async (_, _) => await ConnectAsync();
        approve.Checked += (_, _) => UpdateControls(); approve.Unchecked += (_, _) => UpdateControls();
        Closing += (_, e) => { if (busy) e.Cancel = true; };
        UpdateControls();
    }

    private async Task LoadAdaptersAsync()
    {
        if (busy || reviewed is not null) return;
        busy = true; status.Text = "Recherche des cartes TAP…"; UpdateControls();
        try
        {
            var selected = (adapters.SelectedItem as EthernetAdapter)?.InterfaceGuid ?? previous?.Endpoint.Adapter;
            var response = await inspect("EthernetAdapters", null);
            if (response.Result != "accepted" || response.EthernetAdapters is null)
                throw new InvalidDataException($"Inventaire Ethernet : {response.Result}");
            var taps = response.EthernetAdapters.Where(a => string.Equals(a.Kind, "tap", StringComparison.OrdinalIgnoreCase)).ToArray();
            adapters.ItemsSource = taps;
            adapters.SelectedItem = taps.FirstOrDefault(card => card.InterfaceGuid == selected);
            if (selected is null && taps.Length == 1) adapters.SelectedIndex = 0;
            LoadTransportInterfaces((transport.SelectedItem as TransportChoice)?.InterfaceId);
            UpdateAdapterControls();
            status.Text = "";
        }
        catch (Exception e) { adapters.ItemsSource = null; inventory.Text = "Inventaire des cartes indisponible."; status.Text = e.Message; }
        finally { busy = false; UpdateControls(); }
    }

    private void LoadTransportInterfaces(Guid? selected)
    {
        var tapIds = adapters.Items.OfType<EthernetAdapter>().Select(card => card.InterfaceGuid).ToHashSet();
        var choices = NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == OperationalStatus.Up && nic.Supports(NetworkInterfaceComponent.IPv4) &&
                nic.NetworkInterfaceType is not (NetworkInterfaceType.Tunnel or NetworkInterfaceType.Loopback) &&
                Guid.TryParse(nic.Id, out var id) && !tapIds.Contains(id))
            .OrderBy(nic => nic.Name, StringComparer.CurrentCultureIgnoreCase)
            .Select(nic => new TransportChoice(Guid.Parse(nic.Id), nic.Name))
            .Prepend(new TransportChoice(null, "Automatique"))
            .ToList();
        var current = choices.SingleOrDefault(choice => choice.InterfaceId == selected);
        if (current is null)
        {
            current = new TransportChoice(selected, "Interface enregistrée indisponible");
            choices.Add(current);
        }
        transport.ItemsSource = choices;
        transport.SelectedItem = current;
    }

    private async Task ReviewAsync()
    {
        if (busy || reviewed is not null) return;
        if (!ushort.TryParse(port.Text, out ushort portNumber)) { status.Text = "Port invalide."; return; }
        if (adapters.Items.Count == 0) { status.Text = "Aucune carte TAP détectée. Actualisez les cartes après avoir vérifié leur installation."; return; }
        var adapter = advanced.IsChecked == true ? adapters.SelectedItem as EthernetAdapter : null;
        if (advanced.IsChecked == true && adapter is null) { status.Text = "Choisissez la carte TAP à associer à ce hub."; return; }
        var chosenTransport = (transport.SelectedItem as TransportChoice)?.InterfaceId;
        var candidate = new DirectEthernetConnection(server.Text.Trim(), portNumber, hub.Text.Trim(), adapter?.InterfaceGuid,
            TransportInterface: chosenTransport);
        try { candidate.Validate(false); }
        catch (Exception e) when (e is InvalidDataException or ArgumentException) { status.Text = e.Message; return; }
        busy = true; status.Text = "Vérification du certificat du serveur…"; UpdateControls();
        try
        {
            var response = await inspect("ReviewDirectEthernetServer", candidate);
            var result = response.DirectServer;
            if (result is null) { status.Text = ActiveProtocol.ResultLabel(response.Result); return; }
            if (!string.Equals(result.Server, candidate.Server, StringComparison.OrdinalIgnoreCase) || result.Port != candidate.Port ||
                string.IsNullOrWhiteSpace(result.Subject) || result.Subject.Any(char.IsControl) ||
                result.CertificateSha256 is not { Length: 64 } || !result.CertificateSha256.All(Uri.IsHexDigit))
                throw new InvalidDataException("Identité du serveur invalide.");
            request = candidate; reviewed = result;
            bool sameTarget = previous?.Endpoint is { } savedEndpoint &&
                candidate.Server.Equals(savedEndpoint.Server, StringComparison.OrdinalIgnoreCase) &&
                candidate.Port == savedEndpoint.Port && candidate.Hub == savedEndpoint.Hub;
            bool known = sameTarget && string.Equals(result.CertificateSha256, previous!.Endpoint.CertificateSha256, StringComparison.OrdinalIgnoreCase);
            approve.IsChecked = known;
            identity.Text = $"Serveur : {result.Server}:{result.Port}\nSujet : {result.Subject}\nEmpreinte SHA-256 : {result.CertificateSha256}";
            status.Text = known ? "Certificat vérifié et conforme à la connexion enregistrée." :
                sameTarget ? "Le certificat du serveur a changé. Confirmez sa nouvelle identité pour continuer." :
                    "Certificat vérifié. Confirmez l’identité du serveur pour continuer.";
        }
        catch (Exception e) { status.Text = e.Message; }
        finally { busy = false; UpdateControls(); }
    }

    private async Task ConnectAsync()
    {
        if (busy || request is null || reviewed is null || approve.IsChecked != true) return;
        var candidate = request with { CertificateSha256 = reviewed.CertificateSha256 };
        try { candidate.Validate(true); }
        catch (Exception e) when (e is InvalidDataException or ArgumentException) { status.Text = e.Message; return; }
        bool exactSavedTarget = previous?.Endpoint == candidate;
        var profile = new ClientProfile("direct", "Connexion Ethernet directe", $"{candidate.Server}:{candidate.Port}", null, null, Array.Empty<string>(), "DirectoryPassword", Hub: candidate.Hub);
        var credentials = new DirectoryCredentialWindow(profile, exactSavedTarget ? previous!.Username : "") { Owner = this };
        if (credentials.ShowDialog() != true || credentials.ProtectedPassword is not byte[] secret) return;
        busy = true; status.Text = "Envoi de la demande de connexion…"; UpdateControls();
        try
        {
            var response = await ActivePipe.Send("ConnectDirectEthernet", username: credentials.Username, protectedPassword: secret, direct: candidate);
            if (response.Result != "accepted")
            {
                status.Text = ActiveProtocol.ResultLabel(response.Result);
                return;
            }
            if (remember.IsChecked == true)
            {
                string label = name.Text.Trim();
                if (label.Length == 0) label = candidate.Hub;
                try { SavedEthernetConnections.Save(new(previous?.Id ?? Guid.NewGuid(), label, candidate, credentials.Username)); }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or System.Security.SecurityException)
                { status.Text = "Demande transmise au service. Impossible de mémoriser les réglages."; return; }
            }
            busy = false;
            DialogResult = true;
        }
        catch (Exception e) { status.Text = e.Message; }
        finally { CryptographicOperations.ZeroMemory(secret); busy = false; UpdateControls(); }
    }

    private void ResetReview()
    {
        if (busy) return;
        request = null; reviewed = null; approve.IsChecked = false; status.Text = ""; UpdateControls();
    }

    private void UpdateControls()
    {
        bool hasReview = reviewed is not null;
        form.IsEnabled = !busy && !hasReview;
        verify.Visibility = hasReview ? Visibility.Collapsed : Visibility.Visible; verify.IsEnabled = !busy;
        modify.Visibility = hasReview ? Visibility.Visible : Visibility.Collapsed; modify.IsEnabled = !busy;
        connect.Visibility = hasReview ? Visibility.Visible : Visibility.Collapsed; connect.IsEnabled = !busy && approve.IsChecked == true;
        approve.IsEnabled = !busy; cancel.IsEnabled = !busy;
        reviewPanel.Visibility = hasReview ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdateAdapterControls()
    {
        bool manual = advanced.IsChecked == true;
        adapterChoice.Visibility = manual ? Visibility.Visible : Visibility.Collapsed;
        inventory.Text = adapters.Items.Count == 0 ? "Aucune carte TAP disponible." :
            manual ? "Cette association est enregistrée avec la connexion au hub." :
                "Kermaria choisit automatiquement la carte TAP autorisée par le serveur.";
    }
}
