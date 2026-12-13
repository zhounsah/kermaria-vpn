using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using Kermaria.ServiceProtocol;

namespace Kermaria.L3Active.Client;

internal sealed class ManagedAdaptersWindow : Window
{
    private readonly TextBlock state = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 14) };
    private readonly DataGrid table = new()
    {
        AutoGenerateColumns = false, IsReadOnly = true, CanUserAddRows = false, CanUserDeleteRows = false,
        SelectionMode = DataGridSelectionMode.Single, HeadersVisibility = DataGridHeadersVisibility.Column
    };
    private readonly Button assignments = new() { Content = "Affectation des profils", Margin = new Thickness(0, 0, 8, 0),
        Padding = new Thickness(12, 6, 12, 6), Visibility = Visibility.Collapsed };
    private readonly Button traffic = new() { Content = "Mode de trafic", Margin = new Thickness(0, 0, 8, 0),
        Padding = new Thickness(12, 6, 12, 6), Visibility = Visibility.Collapsed };
    private ManagedAdapterInventory? inventory;
    private readonly Button refresh = new() { Content = "Actualiser", Padding = new Thickness(14, 6, 14, 6) };
    private readonly Button requestAdapter = new() { Content = "Demander une carte L2/L3", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(0, 0, 8, 0), Visibility = Visibility.Collapsed };
    private readonly StackPanel overridePanel = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 0, 12) };
    private readonly ComboBox overrideTraffic = new() { MinWidth = 175 };
    private readonly ComboBox overrideCards = new() { DisplayMemberPath = nameof(ManagedAssignmentChoice.Name), MinWidth = 155 };
    private readonly ComboBox overrideProfiles = new() { DisplayMemberPath = nameof(ManagedOverrideProfile.Name), MinWidth = 155 };
    private readonly Button useProfile = new() { Content = "Connecter temporairement", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(0, 0, 8, 0) };
    private readonly Button suspend = new() { Content = "Suspendre la connexion", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(0, 0, 8, 0) };
    private readonly CheckBox changeRoutes = new() { Content = "Remplacer les routes" };
    private readonly CheckBox changeDns = new() { Content = "Remplacer les DNS" };
    private readonly TextBox overrideRoutes = new() { MaxLength = 2500, MinWidth = 245, IsEnabled = false };
    private readonly TextBox overrideDns = new() { MaxLength = 300, MinWidth = 245, IsEnabled = false };
    private readonly Expander overrideNetwork = new() { Header = "Réseau temporaire", Visibility = Visibility.Collapsed };
    private readonly PasswordBox secret = new() { MaxLength = 128, MinWidth = 150 };
    private readonly TextBox reason = new() { MaxLength = 256, MinWidth = 170 };
    private readonly TextBox minutes = new() { MaxLength = 8, Width = 85 };
    private readonly TextBlock overrideFeedback = new() { TextWrapping = TextWrapping.Wrap };

    internal ManagedAdaptersWindow(Window owner)
    {
        Title = "Adaptateurs réseau VPN";
        Owner = owner;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Width = 920;
        Height = 510;
        MinWidth = 680;
        MinHeight = 350;
        FontFamily = owner.FontFamily;
        SetResourceReference(BackgroundProperty, "ApplicationBackgroundBrush");
        SetResourceReference(ForegroundProperty, "TextFillColorPrimaryBrush");

        var layout = new DockPanel { Margin = new Thickness(24) };
        Content = layout;
        var header = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        layout.Children.Add(header);
        DockPanel.SetDock(refresh, Dock.Right);
        header.Children.Add(refresh);
        DockPanel.SetDock(requestAdapter, Dock.Right);
        header.Children.Add(requestAdapter);
        requestAdapter.Click += async (_, _) => await ExportAdapterRequestAsync();
        DockPanel.SetDock(assignments, Dock.Right);
        header.Children.Add(assignments);
        assignments.Click += (_, _) => ShowAssignments();
        DockPanel.SetDock(traffic, Dock.Right);
        header.Children.Add(traffic);
        traffic.Click += (_, _) => ShowTrafficProfiles();
        header.Children.Add(new TextBlock { Text = Title, FontSize = 23, FontWeight = FontWeights.SemiBold });
        DockPanel.SetDock(state, Dock.Top);
        layout.Children.Add(state);
        var managementHint = new TextBlock
        {
            Text = "Les adaptateurs sont gérés depuis la console Web par configuration signée. " +
                   "Pour en ajouter un, l'administrateur doit autoriser sa création et son attribution à ce poste. " +
                   "Ce client n'installe pas de carte non autorisée.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 14)
        };
        DockPanel.SetDock(managementHint, Dock.Top);
        layout.Children.Add(managementHint);
        DockPanel.SetDock(overridePanel, Dock.Top);
        layout.Children.Add(overridePanel);
        layout.Children.Add(table);

        AddColumn("Nom", nameof(AdapterDisplay.Name), 1.4);
        AddColumn("Type", nameof(AdapterDisplay.Kind), 0.5);
        AddColumn("État Windows", nameof(AdapterDisplay.State), 1.0);
        AddColumn("Session VPN", nameof(AdapterDisplay.Session), 1.0);
        AddColumn("Adresses observées", nameof(AdapterDisplay.Addresses), 1.4);
        AddColumn("Profils affectés", nameof(AdapterDisplay.Profiles), 1.4);
        ConfigureOverrideControls();

        Loaded += async (_, _) => await RefreshAsync();
        refresh.Click += async (_, _) => await RefreshAsync();
    }

    // A request is an untrusted proposal exported for explicit Web-admin review.
    // It never installs an adapter or grants ManageAdapters locally.
    private async Task ExportAdapterRequestAsync()
    {
        requestAdapter.IsEnabled = false;
        try
        {
            var info = (await ActivePipe.Send("ClientInfo")).Info;
            var serviceInventory = (await ActivePipe.Send("ManagedAdapters")).ManagedAdapters;
            if (serviceInventory is null) throw new InvalidDataException("Gestion du poste absente.");

            var dialog = new Window
            {
                Title = "Demander une carte VPN",
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Width = 500,
                Height = 300,
                MinWidth = 450,
                MinHeight = 280,
                FontFamily = FontFamily
            };
            dialog.SetResourceReference(BackgroundProperty, "ApplicationBackgroundBrush");
            dialog.SetResourceReference(ForegroundProperty, "TextFillColorPrimaryBrush");
            var fields = new StackPanel { Margin = new Thickness(22) };
            dialog.Content = fields;
            fields.Children.Add(new TextBlock
            {
                Text = "La demande sera enregistrée dans un fichier à faire approuver par un administrateur. Aucune carte ne sera installée automatiquement.",
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 14)
            });
            fields.Children.Add(new Label { Content = "Type de carte" });
            var kind = new ComboBox { MinHeight = 30 };
            kind.Items.Add(new ComboBoxItem { Content = "L3 — IP / Wintun", Tag = "l3" });
            kind.Items.Add(new ComboBoxItem { Content = "L2 — Ethernet / NDIS", Tag = "l2" });
            kind.SelectedIndex = 0;
            fields.Children.Add(kind);
            fields.Children.Add(new Label { Content = "Nom demandé" });
            var name = new TextBox { Text = "Kermaria VPN supplémentaire", MaxLength = 80, MinHeight = 30 };
            fields.Children.Add(name);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 15, 0, 0) };
            var save = new Button { Content = "Exporter pour approbation", Padding = new Thickness(12, 6, 12, 6) };
            var cancel = new Button { Content = "Annuler", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(10, 0, 0, 0) };
            buttons.Children.Add(save);
            buttons.Children.Add(cancel);
            fields.Children.Add(buttons);
            save.Click += (_, _) => dialog.DialogResult = true;
            cancel.Click += (_, _) => dialog.DialogResult = false;
            if (dialog.ShowDialog() != true) return;

            string requestedKind = ((ComboBoxItem)kind.SelectedItem).Tag.ToString()!;
            var request = AdapterRequestFile.Create(info, serviceInventory.State, requestedKind, name.Text, DateTimeOffset.UtcNow);
            var target = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Enregistrer la demande publique pour la console Web",
                Filter = "Demande d'adaptateur Kermaria (*.json)|*.json",
                DefaultExt = ".json",
                AddExtension = true,
                OverwritePrompt = false,
                FileName = "kermaria-demande-adaptateur-" + request.RequestId.ToString("N") + ".json"
            };
            if (target.ShowDialog(this) != true) return;
            if (File.Exists(target.FileName))
                throw new IOException("Ce fichier existe déjà. Choisissez un autre emplacement.");
            string content = AdapterRequestFile.Serialize(request, DateTimeOffset.UtcNow);
            using var stream = new FileStream(target.FileName, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            byte[] bytes = new System.Text.UTF8Encoding(false).GetBytes(content);
            stream.Write(bytes);
            stream.Flush(true);
            state.Text = "Demande exportée. Importez-la dans la console Web du même poste pour validation par un administrateur. Ce document n'est pas une autorisation signée.";
        }
        catch (Exception error) when (ServiceError(error) || error is ArgumentException)
        {
            state.Text = "Demande non créée : poste non autorisé, service indisponible ou données invalides.";
        }
        finally { requestAdapter.IsEnabled = true; }
    }
    private void ShowTrafficProfiles()
    {
        if (inventory?.TrafficProfiles is not { Length: > 0 } profiles)
            return;
        var window = new Window { Title = "Mode de trafic", Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Width = 660, Height = 420,
            MinWidth = 550, MinHeight = 280, FontFamily = FontFamily };
        var layout = new DockPanel { Margin = new Thickness(22) };
        var help = new TextBlock { Text = "Le choix s’applique à la prochaine connexion du profil.",
            TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 10) };
        DockPanel.SetDock(help, Dock.Top);
        layout.Children.Add(help);
        var feedback = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
        DockPanel.SetDock(feedback, Dock.Bottom);
        layout.Children.Add(feedback);
        var rows = new StackPanel();
        layout.Children.Add(new ScrollViewer { Content = rows });
        foreach (var profile in profiles)
        {
            var row = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
            var modes = new ComboBox { MinWidth = 170, Margin = new Thickness(8, 0, 8, 0) };
            foreach (var mode in profile.Allowed)
                modes.Items.Add(new ComboBoxItem { Tag = mode, Content = mode == "FullTunnel" ? "Tout Internet IPv4" : "Réseaux autorisés" });
            modes.SelectedIndex = Array.IndexOf(profile.Allowed, profile.Selected);
            row.Children.Add(new Label { Content = profile.Name, Target = modes });
            row.Children.Add(modes);
            var save = new Button { Content = "Enregistrer", Padding = new Thickness(10, 4, 10, 4), IsEnabled = false };
            modes.SelectionChanged += (_, _) => save.IsEnabled = modes.SelectedItem is ComboBoxItem { Tag: string mode } && mode != profile.Selected;
            save.Click += async (_, _) =>
            {
                if (modes.SelectedItem is not ComboBoxItem { Tag: string mode })
                    return;
                rows.IsEnabled = false;
                try
                {
                    var result = await ActivePipe.Send("SelectManagedTrafficMode", traffic: new(profile.ProfileId, profile.Revision, mode));
                    if (result.Result == "mode_selected")
                    {
                        window.Close();
                        await RefreshAsync();
                        return;
                    }
                    feedback.Text = "Choix refusé. Actualisez le profil et vérifiez ses droits.";
                }
                catch (Exception error) when (ServiceError(error))
                {
                    feedback.Text = "Le service n’a pas confirmé le choix.";
                }
                finally { rows.IsEnabled = true; }
            };
            row.Children.Add(save);
            rows.Children.Add(row);
        }
        window.Content = layout;
        window.ShowDialog();
    }

    private void ShowAssignments()
    {
        if (inventory is not { AssignmentRevision: long revision, Assignments: { } profiles, AssignmentCards: { } cards })
            return;
        var window = new Window { Title = "Affectation des profils VPN", Owner = this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner, Width = 680, Height = 430,
            MinWidth = 560, MinHeight = 300, FontFamily = FontFamily };
        var layout = new DockPanel { Margin = new Thickness(24) };
        var feedback = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(feedback, Dock.Bottom);
        layout.Children.Add(feedback);
        var rows = new StackPanel();
        layout.Children.Add(new ScrollViewer { Content = rows, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        foreach (var profile in profiles)
        {
            var field = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            field.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            field.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2, GridUnitType.Star) });
            field.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var choices = cards.Where(card => card.Kind == profile.Kind && (card.Present || card.AdapterId == profile.AdapterId)).ToArray();
            var selector = new ComboBox { Margin = new Thickness(8, 0, 8, 0) };
            foreach (var card in choices)
                selector.Items.Add(new ComboBoxItem { Tag = card.AdapterId, Content = card.Present ? card.Name : card.Name + " (indisponible)" });
            selector.SelectedIndex = Array.FindIndex(choices, card => card.AdapterId == profile.AdapterId);
            var label = new Label { Content = profile.Name, Target = selector };
            var save = new Button { Content = profile.SessionId is not null ? "Déconnecter puis appliquer" : "Appliquer",
                Padding = new Thickness(10, 4, 10, 4), IsEnabled = false };
            selector.SelectionChanged += (_, _) => save.IsEnabled = selector.SelectedItem is ComboBoxItem { Tag: Guid id } &&
                id != profile.AdapterId;
            save.Click += async (_, _) =>
            {
                if (selector.SelectedItem is not ComboBoxItem { Tag: Guid id })
                    return;
                rows.IsEnabled = false;
                try
                {
                    var result = await ActivePipe.Send("AssignManagedAdapter",
                        assignment: new(profile.ProfileId, profile.AdapterId, id, revision, profile.SessionId is not null, profile.SessionId));
                    if (result.Result == "assigned")
                    {
                        window.Close();
                        await RefreshAsync();
                        return;
                    }
                    feedback.Text = result.Result == "disconnect_required"
                        ? "La session a changé. Actualisez les affectations avant de confirmer sa déconnexion."
                        : "Affectation refusée. Vérifiez la carte, la révision et les droits du poste.";
                }
                catch (Exception error) when (ServiceError(error))
                {
                    feedback.Text = "Le service n’a pas confirmé l’affectation.";
                }
                finally { rows.IsEnabled = true; }
            };
            Grid.SetColumn(selector, 1);
            Grid.SetColumn(save, 2);
            field.Children.Add(label);
            field.Children.Add(selector);
            field.Children.Add(save);
            rows.Children.Add(field);
        }
        window.Content = layout;
        window.ShowDialog();
    }

    private void ConfigureOverrideControls()
    {
        var fields = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        AddField(fields, "Mot de passe ou code de secours", secret);
        AddField(fields, "Motif", reason);
        AddField(fields, "Durée en minutes (facultative)", minutes);
        AddField(fields, "Profil provisionné", overrideProfiles);
        AddField(fields, "Carte VPN", overrideCards);
        AddField(fields, "Mode temporaire", overrideTraffic);
        overridePanel.Children.Add(fields);
        var networkFields = new StackPanel { Margin = new Thickness(0, 4, 0, 8) };
        AddNetworkField(networkFields, changeRoutes, overrideRoutes, "Préfixes CIDR séparés par des virgules");
        AddNetworkField(networkFields, changeDns, overrideDns, "Adresses DNS séparées par des virgules");
        overrideNetwork.Content = networkFields;
        overridePanel.Children.Add(overrideNetwork);
        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };

        var cancel = new Button { Content = "Annuler la dérogation et réappliquer la configuration centrale", Padding = new Thickness(12, 5, 12, 5) };
        suspend.Click += async (_, _) =>
        {
            if (ReadOverrideInput() is { } input)
                await ExecuteOverrideAsync(actions, "SuspendManagedConnection", input);
        };
        overrideProfiles.SelectionChanged += (_, _) => RefreshOverrideCards();
        overrideCards.SelectionChanged += (_, _) => useProfile.IsEnabled = overrideCards.SelectedItem is ManagedAssignmentChoice;
        useProfile.Click += async (_, _) =>
        {
            if (overrideProfiles.SelectedItem is ManagedOverrideProfile profile && overrideCards.SelectedItem is ManagedAssignmentChoice card &&
                inventory?.OverrideProfileRevision is long revision && ReadOverrideInput() is { } input)
                await ExecuteOverrideAsync(actions, "ConnectManagedOverrideProfile", input with
                {
                    ProfileId = profile.Id, Revision = revision, AdapterId = card.AdapterId,
                    Routes = profile.CanChangeNetwork && changeRoutes.IsChecked == true ? SplitNetworkValues(overrideRoutes.Text) : null,
                    DnsServers = profile.CanChangeNetwork && changeDns.IsChecked == true ? SplitNetworkValues(overrideDns.Text) : null,
                    Mode = (overrideTraffic.SelectedItem as ComboBoxItem)?.Tag as string
                });
        };
        cancel.Click += async (_, _) => await ExecuteOverrideAsync(actions, "CancelManagedOverride", null);
        actions.Children.Add(suspend);
        actions.Children.Add(useProfile);
        actions.Children.Add(cancel);
        overridePanel.Children.Add(actions);
        overridePanel.Children.Add(overrideFeedback);
    }

    private static void AddNetworkField(Panel panel, CheckBox change, TextBox input, string description)
    {
        change.Checked += (_, _) => input.IsEnabled = true;
        change.Unchecked += (_, _) => input.IsEnabled = false;
        panel.Children.Add(change);
        var label = new Label { Content = description, Target = input, Padding = new Thickness(0, 0, 0, 3) };
        panel.Children.Add(label);
        panel.Children.Add(input);
    }

    private static string[] SplitNetworkValues(string value) =>
        value.Split([',', ' ', '\t', '\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);

    private void RefreshOverrideCards()
    {
        var selected = overrideProfiles.SelectedItem as ManagedOverrideProfile;
        if (overrideTraffic.Parent is StackPanel trafficField)
            trafficField.Visibility = selected?.AllowedOverrideModes is { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;
        overrideTraffic.Items.Clear();
        overrideTraffic.Items.Add(new ComboBoxItem { Content = "Choix du profil" });
        foreach (var mode in selected?.AllowedOverrideModes ?? [])
            overrideTraffic.Items.Add(new ComboBoxItem { Tag = mode, Content = mode == "FullTunnel" ? "Tout Internet IPv4" : "Réseaux autorisés" });
        overrideTraffic.SelectedIndex = 0;
        overrideNetwork.Visibility = selected?.CanChangeNetwork == true ? Visibility.Visible : Visibility.Collapsed;
        overrideNetwork.IsExpanded = false;
        changeRoutes.IsChecked = false;
        changeDns.IsChecked = false;
        overrideRoutes.Clear();
        overrideDns.Clear();
        var cards = selected is null ? [] : inventory?.OverrideCards?.Where(card =>
            card.Kind == selected.Kind && (card.AdapterId == selected.AdapterId || selected.CanChooseAlternate)).ToArray() ?? [];
        overrideCards.ItemsSource = cards;
        overrideCards.SelectedItem = cards.SingleOrDefault(card => card.AdapterId == selected?.AdapterId);
        useProfile.IsEnabled = overrideCards.SelectedItem is ManagedAssignmentChoice;
    }

    private ManagedOverrideInput? ReadOverrideInput()
    {
        string value = secret.Password;
        secret.Clear();
        if (value.Length < 12 || !value.All(char.IsAsciiLetterOrDigit) || string.IsNullOrWhiteSpace(reason.Text))
        {
            overrideFeedback.Text = "Renseignez le mot de passe ou le code de secours et le motif.";
            return null;
        }
        int? duration = null;
        if (!string.IsNullOrWhiteSpace(minutes.Text))
        {
            if (!int.TryParse(minutes.Text, out var valueMinutes) || valueMinutes <= 0 || valueMinutes > int.MaxValue / 60)
            {
                overrideFeedback.Text = "Durée invalide.";
                return null;
            }
            duration = valueMinutes * 60;
        }
        return new(value, reason.Text.Trim(), duration);
    }

    private static void AddField(Panel fields, string title, Control value)
    {
        var field = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
        field.Children.Add(new Label { Content = title, Target = value, Padding = new Thickness(0, 0, 0, 3) });
        field.Children.Add(value);
        fields.Children.Add(field);
    }

    private async Task ExecuteOverrideAsync(Panel actions, string operation, ManagedOverrideInput? input)
    {
        actions.IsEnabled = false;
        try
        {
            var reply = (await ActivePipe.Send(operation, localOverride: input)).Override!;
            overrideFeedback.Text = reply.State switch
            {
                "profile_connected" => "Profil connecté temporairement jusqu’à " + reply.Until!.Value.ToLocalTime().ToString("HH:mm:ss") + ".",
                "suspended" => "Connexion suspendue jusqu’à " + reply.Until!.Value.ToLocalTime().ToString("HH:mm:ss") + ".",
                "denied" when reply.RetryAt is { } retry => "Identifiant refusé. Nouvelle tentative à partir de " + retry.ToLocalTime().ToString("HH:mm:ss") + ".",
                "denied" => "Dérogation refusée.",
                "drain_pending" => "Dérogation active. La fermeture de la session reste à confirmer.",
                "restore_pending" => "Dérogation annulée. La configuration centrale reste à réappliquer.",
                _ => "La dérogation est indisponible."
            };
            await RefreshAsync();
        }
        catch (Exception error) when (ServiceError(error))
        {
            overrideFeedback.Text = "Le service n’a pas confirmé le résultat.";
        }
        finally { actions.IsEnabled = true; }
    }

    private void AddColumn(string header, string property, double width) =>
        table.Columns.Add(new DataGridTextColumn { Header = header, Binding = new Binding(property),
            Width = new DataGridLength(width, DataGridLengthUnitType.Star) });

    private async Task RefreshAsync()
    {
        refresh.IsEnabled = false;
        state.Text = "Lecture de l’inventaire du service…";
        try
        {
            inventory = (await ActivePipe.Send("ManagedAdapters")).ManagedAdapters!;
            requestAdapter.Visibility = inventory.State == "available" ? Visibility.Visible : Visibility.Collapsed;
            assignments.Visibility = inventory.Assignments is { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;
            traffic.Visibility = inventory.TrafficProfiles is { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;
            table.ItemsSource = inventory.Adapters.Select(ToDisplay).Concat((inventory.PendingRetirement ?? []).Select(adapter =>
                ToDisplay(adapter) with { Name = adapter.Name + " (retrait à vérifier)" })).ToArray();
            bool hasProfiles = inventory.OverrideProfiles is { Length: > 0 };
            overrideProfiles.ItemsSource = inventory.OverrideProfiles;
            if (overrideProfiles.Parent is StackPanel profileField)
                profileField.Visibility = hasProfiles ? Visibility.Visible : Visibility.Collapsed;
            if (overrideCards.Parent is StackPanel cardField)
                cardField.Visibility = hasProfiles ? Visibility.Visible : Visibility.Collapsed;
            useProfile.Visibility = hasProfiles ? Visibility.Visible : Visibility.Collapsed;
            RefreshOverrideCards();
            suspend.Visibility = inventory.CanSuspend ? Visibility.Visible : Visibility.Collapsed;
            overridePanel.Visibility = inventory.CanSuspend || hasProfiles || inventory.OverrideUntil is not null
                ? Visibility.Visible : Visibility.Collapsed;
            state.Text = inventory.State switch
            {
                "unconfigured" => "La gestion des adaptateurs n’est pas configurée sur ce poste.",
                "awaiting_configuration" => "Le service attend une configuration centrale.",
                "available" when inventory.Adapters.Length == 0 => "Aucun adaptateur administré dans la configuration reçue.",
                "available" => $"Observation du service à {inventory.ObservedAt!.Value.ToLocalTime():HH:mm:ss}.",
                _ => "L’inventaire des adaptateurs est indisponible."
            };
            if (inventory.OverrideUntil is { } until)
                state.Text += " Dérogation active jusqu’à " + until.ToLocalTime().ToString("HH:mm:ss") + ".";
            if (inventory.ErrorCode is not null)
                state.Text += " Dernière application en échec (" + inventory.ErrorCode + ").";
        }
        catch (Exception error) when (ServiceError(error))
        {
            inventory = null;
            requestAdapter.Visibility = Visibility.Collapsed;
            assignments.Visibility = Visibility.Collapsed;
            traffic.Visibility = Visibility.Collapsed;
            table.ItemsSource = null;
            overridePanel.Visibility = Visibility.Collapsed;
            state.Text = "Le service VPN n’a pas fourni d’inventaire des adaptateurs.";
        }
        finally { refresh.IsEnabled = true; }
    }

    private static bool ServiceError(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException or
        System.Management.ManagementException or System.Text.Json.JsonException or OperationCanceledException or System.Security.SecurityException;

    private static AdapterDisplay ToDisplay(ManagedAdapterRow row) =>
        new(row.Name, row.Kind, row.State switch
        {
            "Present" => "Présent",
            "Missing" => "Manquant",
            _ => "Indisponible"
        }, row.Addresses.Length == 0 ? "—" : string.Join(", ", row.Addresses),
            row.Profiles.Length == 0 ? "—" : string.Join(", ", row.Profiles), row.Session switch
            {
                "Connecting" => "Connexion",
                "Connected" => "Connectée",
                "Stopping" => "Déconnexion",
                "Faulted" => "Échec",
                _ => "—"
            });

    private sealed record AdapterDisplay(string Name, string Kind, string State, string Addresses, string Profiles, string Session);
}
