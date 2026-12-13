using System.Security;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Kermaria.ServiceProtocol;
using Microsoft.Win32;

namespace Kermaria.L3Active.Client;

internal sealed partial class ActiveWindow
{
    private sealed record SimpleProfile(string Name, string? ProfileId, Guid? SavedId);

    readonly Grid advancedView;
    ScrollViewer? simpleView;
    readonly DispatcherTimer durationTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    readonly ComboBox simpleProfiles = new() { MinHeight = 42, FontSize = 15, DisplayMemberPath = nameof(SimpleProfile.Name) };
    readonly TextBlock simpleState = new() { FontSize = 28, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center };
    readonly TextBlock simpleDuration = new() { FontSize = 14, TextAlignment = TextAlignment.Center };
    readonly TextBlock simpleMessage = new() { FontSize = 13, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center };
    readonly Button repairAccess = new() { Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed };
    readonly Button simpleToggle = new() { MinHeight = 46, FontSize = 16, FontWeight = FontWeights.SemiBold, HorizontalAlignment = HorizontalAlignment.Stretch };
    readonly Button advancedLink = new() { Padding = new Thickness(10, 5, 10, 5), HorizontalAlignment = HorizontalAlignment.Center };
    readonly Border stateDot = new() { Width = 9, Height = 9, CornerRadius = new CornerRadius(5), Margin = new Thickness(0, 0, 0, 10) };
    bool advancedMode, authenticationPrompt, updatingSimpleProfiles;
    DateTimeOffset? connectedAt;
    string? lastTrayState;
    string? lastTrayMessage;
    readonly Queue<string> sessionEvents = new();
    SimpleProfile[] simpleChoices = [];
    SavedEthernetConnection[] savedConnections = [];
    SavedEthernetConnection? selectedSavedConnection;
    PresentationPolicy? PresentationPolicy => info?.PresentationPolicy;
    bool AllowAdvanced => info is not null && PresentationPolicy?.AllowAdvanced != false;
    bool AllowDisconnect => info is not null && PresentationPolicy?.AllowDisconnect != false;
    bool AllowProfileChanges => info is not null && PresentationPolicy?.AllowProfileChanges != false;
    bool AllowDirectConnections => AllowAdvanced && AllowProfileChanges && PresentationPolicy?.ForcedProfileId is null;
    bool CanStartConnection => currentState is "Idle" or "Faulted";
    bool HasActiveConnection => currentState is "Connecting" or "Connected" or "Reconnecting" or "Disconnecting";
    static string ServiceUnavailableMessage => ClientLanguage.Text(
        "Le service VPN est indisponible. Réessayez ou contactez votre administrateur.",
        "The VPN service is unavailable. Try again or contact your administrator.");
    internal static bool UsesDarkTheme => !SystemParameters.HighContrast &&
        Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) is 0;

    void ConfigureSimpleWindow()
    {
        advancedMode = false;
        MinWidth = 350;
        MinHeight = 410;
        Width = 430;
        Height = 500;
        bool dark = UsesDarkTheme;
        Brush surface = SystemParameters.HighContrast ? SystemColors.WindowBrush : Brush(dark ? "#101E27" : "#FFFFFF");
        Brush ink = SystemParameters.HighContrast ? SystemColors.WindowTextBrush : Brush(dark ? "#EDF7F7" : "#132A34");
        Brush muted = SystemParameters.HighContrast ? SystemColors.WindowTextBrush : Brush(dark ? "#A7C0C7" : "#526975");
        Brush outline = SystemParameters.HighContrast ? SystemColors.WindowTextBrush : Brush(dark ? "#345660" : "#CBDBE0");
        Brush primary = SystemParameters.HighContrast ? SystemColors.HighlightBrush : Brush("#096369");
        Background = SystemParameters.HighContrast ? surface : Brush(dark ? "#0B161D" : "#F1F6F7");
        Foreground = ink;
        simpleState.Foreground = ink;
        simpleDuration.Foreground = muted;
        simpleMessage.Foreground = muted;
        simpleProfiles.Foreground = ink;
        simpleProfiles.Background = surface;
        simpleProfiles.BorderBrush = outline;
        simpleToggle.Background = primary;
        simpleToggle.BorderBrush = primary;
        simpleToggle.Foreground = SystemParameters.HighContrast ? SystemColors.HighlightTextBrush : Brushes.White;
        advancedLink.Foreground = muted;
        advancedLink.Background = Brushes.Transparent;
        advancedLink.BorderBrush = Brushes.Transparent;

        if (simpleView is not null)
        {
            Content = simpleView;
            return;
        }
        var panel = new StackPanel { Margin = new Thickness(27, 24, 27, 17) };
        simpleView = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = panel };
        Content = simpleView;
        var brand = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 21) };
        var mark = new Border
        {
            Width = 34, Height = 34, Background = primary, CornerRadius = new CornerRadius(8),
            Child = new TextBlock { Text = "K", FontSize = 19, FontWeight = FontWeights.Bold, Foreground = simpleToggle.Foreground,
                HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center }
        };
        brand.Children.Add(mark);
        brand.Children.Add(new TextBlock { Text = Title, FontSize = 19, FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(11, 0, 0, 0) });
        panel.Children.Add(brand);

        var card = new StackPanel();
        panel.Children.Add(new Border { Background = surface, BorderBrush = outline, BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(14), Padding = new Thickness(22, 23, 22, 21), Child = card });
        card.Children.Add(stateDot);
        card.Children.Add(simpleState);
        simpleDuration.Margin = new Thickness(0, 5, 0, 20);
        card.Children.Add(simpleDuration);
        string profileLabel = ClientLanguage.Text("Profil VPN", "VPN profile");
        card.Children.Add(new TextBlock { Text = profileLabel, FontSize = 13, FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 0, 0, 6) });
        AutomationProperties.SetName(simpleProfiles, profileLabel);
        AutomationProperties.SetAutomationId(simpleProfiles, "SimpleProfile");
        simpleProfiles.SelectionChanged -= SelectSimpleProfile;
        simpleProfiles.SelectionChanged += SelectSimpleProfile;
        card.Children.Add(simpleProfiles);

        AutomationProperties.SetAutomationId(simpleToggle, "SimpleToggle");
        simpleToggle.Margin = new Thickness(0, 14, 0, 0);
        simpleToggle.Click -= ToggleConnection;
        simpleToggle.Click += ToggleConnection;
        card.Children.Add(simpleToggle);
        simpleMessage.Margin = new Thickness(0, 12, 0, 0);
        AutomationProperties.SetLiveSetting(simpleMessage, AutomationLiveSetting.Polite);
        card.Children.Add(simpleMessage);
        repairAccess.Content = ClientLanguage.Text("Rétablir mon accès Windows", "Restore my Windows access");
        AutomationProperties.SetAutomationId(repairAccess, "RestoreLocalAccess");
        repairAccess.Click += async (_, _) => await RestoreLocalAccess();
        card.Children.Add(repairAccess);

        advancedLink.Content = ClientLanguage.Text("Mode avancé", "Advanced mode");
        AutomationProperties.SetAutomationId(advancedLink, "OpenAdvanced");
        advancedLink.Margin = new Thickness(0, 9, 0, 0);
        advancedLink.Click -= OpenAdvanced;
        advancedLink.Click += OpenAdvanced;
        panel.Children.Add(advancedLink);
    }

    void OpenAdvanced(object sender, RoutedEventArgs args)
    {
        if (!AllowAdvanced) return;
        advancedMode = true;
        Content = advancedView;
        MinWidth = 760;
        MinHeight = 560;
        Width = 1050;
        Height = 720;
        Background = Canvas;
        Foreground = Ink;
        var area = SystemParameters.WorkArea;
        Left = Math.Clamp(Left, area.Left, Math.Max(area.Left, area.Right - Width));
        Top = Math.Clamp(Top, area.Top, Math.Max(area.Top, area.Bottom - Height));
        Render();
    }

    void RefreshSavedConnections()
    {
        try { savedConnections = AllowDirectConnections ? SavedEthernetConnections.Load() : []; }
        catch (Exception error) when (error is UnauthorizedAccessException or SecurityException or System.IO.IOException)
        { savedConnections = []; }

        if (selectedSavedConnection is { } previous &&
            savedConnections.FirstOrDefault(item => item.Id == previous.Id) != previous)
            selectedSavedConnection = null;
    }

    void SelectSimpleProfile(object sender, SelectionChangedEventArgs args)
    {
        if (updatingSimpleProfiles) return;
        var choice = simpleProfiles.SelectedItem as SimpleProfile;
        selectedSavedConnection = savedConnections.FirstOrDefault(item => item.Id == choice?.SavedId);
        connection.Choose(info, choice?.ProfileId);
        selectedLayer = ConnectionSelection.LayerFor(connection.Selected, 3);
        message = "";
        Render();
    }

    async void ToggleConnection(object sender, RoutedEventArgs args)
    {
        if (HasActiveConnection)
        {
            await Command("Disconnect");
            return;
        }

        if (selectedLayer == 2 && ConnectionSelection.CanChooseLayer(connection.Selected) &&
            selectedEthernetAdapter is null)
            await DiscoverEthernet();
        await Command("Connect", selectedSavedConnection);
    }

    static ClientProfile DirectCredentialTarget(SavedEthernetConnection saved)
    {
        var endpoint = saved.Endpoint;
        string destination = $"{endpoint.Server}:{endpoint.Port}";
        if (endpoint.Fallback is { } fallback)
            destination += "\n" + ClientLanguage.Text("Secours", "Fallback") + $" {fallback.Server}:{fallback.Port}";
        return new ClientProfile("direct", saved.Name, destination, null, null, [], "DirectoryPassword", Hub: endpoint.Hub);
    }

    void UpdatePresentation()
    {
        string state = authenticationPrompt ? ClientLanguage.Text("Authentification", "Authentication")
            : DisplayState;
        repairAccess.Visibility = accessDenied ? Visibility.Visible : Visibility.Collapsed;
        repairAccess.IsEnabled = accessDenied && !busy;
        UpdateTray(state);
        if (advancedMode) return;

        var choices = ConnectionSelection.Choices(info)
            .Select(choice => new SimpleProfile(choice.Profile.Name, choice.Profile.Id, null))
            .Concat(AllowDirectConnections ? savedConnections.Select(item => new SimpleProfile(item.Name, null, item.Id)) : []).ToArray();
        updatingSimpleProfiles = true;
        try
        {
            if (!choices.SequenceEqual(simpleChoices))
            {
                simpleChoices = choices;
                simpleProfiles.ItemsSource = simpleChoices;
            }
            simpleProfiles.SelectedItem = simpleChoices.FirstOrDefault(choice => selectedSavedConnection is { } saved
                ? choice.SavedId == saved.Id : choice.ProfileId is not null && choice.ProfileId == connection.Selected?.Id);
        }
        finally { updatingSimpleProfiles = false; }

        simpleProfiles.IsEnabled = !busy && CanStartConnection && choices.Length > 0 && PresentationPolicy?.ForcedProfileId is null;
        simpleToggle.Content = HasActiveConnection ? "OFF" : "ON";
        AutomationProperties.SetName(simpleToggle, HasActiveConnection
            ? ClientLanguage.Text("Déconnecter", "Disconnect") : ClientLanguage.Text("Connecter", "Connect"));
        simpleToggle.IsEnabled = !busy && (HasActiveConnection
            ? AllowDisconnect && currentState != "Disconnecting"
            : CanStartConnection && (ConnectionSelection.CanStart(connection.Selected) || selectedSavedConnection is not null && AllowDirectConnections));
        simpleState.Text = state;
        stateDot.Background = currentState switch { "Connected" => Brush("#258C78"), "Faulted" or "Unavailable" => Brush("#A64D32"),
            "Connecting" or "Reconnecting" or "Disconnecting" => Brush("#3D7BA4"), _ => Brush("#7E949A") };
        string displayedMessage = message;
        if (info is not null && HasActiveConnection && !AllowDisconnect)
            displayedMessage = ClientLanguage.Text("Déconnexion interdite par la politique de votre organisation.",
                "Your organization’s policy prevents disconnecting.");
        else if (displayedMessage.Length == 0 && currentState == "Faulted")
            displayedMessage = ClientLanguage.Text("La connexion a échoué. Réessayez ou contactez votre administrateur.",
                "The connection failed. Try again or contact your administrator.");
        else if (displayedMessage.Length == 0 && choices.Length == 0 && CanStartConnection)
            displayedMessage = ClientLanguage.Text("Aucun profil VPN disponible. Contactez votre administrateur.",
                "No VPN profiles are available. Contact your administrator.");
        simpleMessage.Text = displayedMessage;
        simpleMessage.Visibility = displayedMessage.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        advancedLink.Visibility = AllowAdvanced ? Visibility.Visible : Visibility.Collapsed;
        UpdateDuration();
    }

    void UpdateDuration()
    {
        simpleDuration.Text = currentState == "Connected" && connectedAt is { } start
            ? TimeSpan.FromSeconds(Math.Floor(Math.Max(0, (DateTimeOffset.UtcNow - start).TotalSeconds))).ToString("c")
            : "—";
    }

    void ConfigureTray()
    {
        var menu = new System.Windows.Forms.ContextMenuStrip();
        menu.Items.Add(ClientLanguage.Text("Ouvrir", "Open"), null, (_, _) => ShowClient());
        menu.Items.Add(ClientLanguage.Text("Quitter", "Quit"), null, (_, _) => { exitRequested = true; Close(); });
        trayIcon.ContextMenuStrip = menu;
        trayIcon.DoubleClick += (_, _) => ShowClient();
    }

    void ShowClient() { Show(); WindowState = WindowState.Normal; Activate(); }

    void UpdateTray(string state)
    {
        trayIcon.Text = "Kermaria VPN · " + state;
        if (authenticationPrompt) return;
        if (lastTrayState != currentState)
        {
            if (sessionEvents.Count == 128) sessionEvents.Dequeue();
            sessionEvents.Enqueue($"{DateTimeOffset.UtcNow:O}\t{currentState}\t{actualTransport ?? "—"}");
        }
        bool notify = lastTrayState is not null && lastTrayState != currentState &&
            (currentState is "Connected" or "Faulted" or "Reconnecting" ||
             currentState == "Idle" && lastTrayState is "Connected" or "Disconnecting" or "Reconnecting" ||
             currentState == "Unavailable" && lastTrayState == "Connected");
        if (currentState == "Faulted" && lastTrayMessage != message && message.Length > 0) notify = true;
        if (notify)
            trayIcon.ShowBalloonTip(4000, Title, state,
                currentState is "Faulted" or "Unavailable" ? System.Windows.Forms.ToolTipIcon.Warning : System.Windows.Forms.ToolTipIcon.Info);
        lastTrayState = currentState;
        lastTrayMessage = message;
    }

    void AddDesktopSettings()
    {
        var settings = AddCard(ClientLanguage.Text("Préférences Windows", "Windows preferences"));
        var autostart = new CheckBox { Content = ClientLanguage.Text("Afficher l’icône VPN à l’ouverture de session",
            "Show the VPN icon at sign-in"), Foreground = Ink };
        var result = Text("", 13, Muted);
        result.Margin = new Thickness(0, 7, 0, 0);
        try { autostart.IsChecked = DesktopStartup.IsEnabled(); }
        catch (Exception error) when (DesktopStartup.IsPreferenceError(error))
        {
            autostart.IsEnabled = false;
            result.Text = ClientLanguage.Text("Préférence Windows indisponible.", "Windows preference unavailable.");
        }
        autostart.Click += (_, _) =>
        {
            try { DesktopStartup.SetEnabled(autostart.IsChecked == true); }
            catch (Exception error) when (DesktopStartup.IsPreferenceError(error))
            {
                autostart.IsChecked = autostart.IsChecked != true;
                result.Text = ClientLanguage.Text("Windows a refusé la modification.", "Windows denied the change.");
            }
        };
        settings.Children.Add(autostart);
        settings.Children.Add(result);
        var save = Button(ClientLanguage.Text("Exporter le journal de l’interface", "Export UI log"));
        save.Click += async (_, _) =>
        {
            var dialog = new SaveFileDialog { FileName = "Kermaria-VPN-client.log", Filter = "Log (*.log)|*.log" };
            if (dialog.ShowDialog(this) != true) return;
            try { await System.IO.File.WriteAllLinesAsync(dialog.FileName, sessionEvents.ToArray()); }
            catch (Exception error) when (DesktopStartup.IsPreferenceError(error))
            {
                MessageBox.Show(this, ClientLanguage.Text("Impossible d’enregistrer le journal.", "Could not save the log."), Title);
            }
        };
        settings.Children.Add(save);
    }
}
