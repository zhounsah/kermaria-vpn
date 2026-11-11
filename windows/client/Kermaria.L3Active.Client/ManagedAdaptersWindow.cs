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

    internal ManagedAdaptersWindow(Window owner)
    {
        Title = "Adaptateurs réseau VPN";
        Owner = owner;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        Width = 880;
        Height = 465;
        MinWidth = 660;
        MinHeight = 310;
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
        layout.Children.Add(table);

        AddColumn("Nom", nameof(AdapterDisplay.Name), 1.4);
        AddColumn("Type", nameof(AdapterDisplay.Kind), 0.5);
        AddColumn("État Windows", nameof(AdapterDisplay.State), 1.0);
        AddColumn("Session VPN", nameof(AdapterDisplay.Session), 1.0);
        AddColumn("Adresses observées", nameof(AdapterDisplay.Addresses), 1.4);
        AddColumn("Profils affectés", nameof(AdapterDisplay.Profiles), 1.4);

        Loaded += async (_, _) => await RefreshAsync();
        refresh.Click += async (_, _) => await RefreshAsync();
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
            state.Text = inventory.State switch
            {
                "unconfigured" => "La gestion des adaptateurs n’est pas configurée sur ce poste.",
                "awaiting_configuration" => "Le service attend une configuration centrale.",
                "available" when inventory.Adapters.Length == 0 => "Aucun adaptateur administré dans la configuration reçue.",
                "available" => $"Observation du service à {inventory.ObservedAt!.Value.ToLocalTime():HH:mm:ss}.",
                _ => "L’inventaire des adaptateurs est indisponible."
            };
            if (inventory.ErrorCode is not null)
                state.Text += " Dernière application en échec (" + inventory.ErrorCode + ").";
        }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            System.Management.ManagementException or System.Text.Json.JsonException or OperationCanceledException or
            System.Security.SecurityException)
        {
            table.ItemsSource = null;
            state.Text = "Le service VPN n’a pas fourni d’inventaire des adaptateurs.";
        }
        finally { refresh.IsEnabled = true; }
    }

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
