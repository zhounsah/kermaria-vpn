using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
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
    private readonly Button refresh = new() { Content = "Actualiser", Padding = new Thickness(14, 6, 14, 6) };
    private readonly StackPanel overridePanel = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 0, 0, 12) };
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
        Foreground = owner.Foreground;
        Background = Brushes.White;

        var layout = new DockPanel { Margin = new Thickness(24) };
        Content = layout;
        var header = new DockPanel();
        DockPanel.SetDock(header, Dock.Top);
        layout.Children.Add(header);
        DockPanel.SetDock(refresh, Dock.Right);
        header.Children.Add(refresh);
        header.Children.Add(new TextBlock { Text = Title, FontSize = 23, FontWeight = FontWeights.SemiBold });
        DockPanel.SetDock(state, Dock.Top);
        layout.Children.Add(state);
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

    private void ConfigureOverrideControls()
    {
        var fields = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        AddField(fields, "Mot de passe ou code de secours", secret);
        AddField(fields, "Motif", reason);
        AddField(fields, "Durée en minutes (facultative)", minutes);
        overridePanel.Children.Add(fields);
        var actions = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
        var suspend = new Button { Content = "Suspendre la connexion", Padding = new Thickness(12, 5, 12, 5), Margin = new Thickness(0, 0, 8, 0) };
        var cancel = new Button { Content = "Annuler la dérogation et réappliquer la configuration centrale", Padding = new Thickness(12, 5, 12, 5) };
        suspend.Click += async (_, _) =>
        {
            string value = secret.Password;
            secret.Clear();
            if (value.Length < 12 || !value.All(char.IsAsciiLetterOrDigit) || string.IsNullOrWhiteSpace(reason.Text))
            {
                overrideFeedback.Text = "Renseignez le mot de passe ou le code de secours et le motif.";
                return;
            }
            int? duration = null;
            if (!string.IsNullOrWhiteSpace(minutes.Text))
            {
                if (!int.TryParse(minutes.Text, out var valueMinutes) || valueMinutes <= 0 || valueMinutes > int.MaxValue / 60)
                {
                    overrideFeedback.Text = "Durée invalide.";
                    return;
                }
                duration = valueMinutes * 60;
            }
            await ExecuteOverrideAsync(actions, "SuspendManagedConnection", new(value, reason.Text.Trim(), duration));
        };
        cancel.Click += async (_, _) => await ExecuteOverrideAsync(actions, "CancelManagedOverride", null);
        actions.Children.Add(suspend);
        actions.Children.Add(cancel);
        overridePanel.Children.Add(actions);
        overridePanel.Children.Add(overrideFeedback);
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
            var inventory = (await ActivePipe.Send("ManagedAdapters")).ManagedAdapters!;
            table.ItemsSource = inventory.Adapters.Select(ToDisplay).ToArray();
            overridePanel.Visibility = inventory.CanSuspend || inventory.OverrideUntil is not null ? Visibility.Visible : Visibility.Collapsed;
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
