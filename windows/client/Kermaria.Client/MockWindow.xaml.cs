using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Kermaria.Client;

// Deliberately disconnected from the real agent, driver, sockets and profiles.
public partial class MockWindow : Window
{
    public sealed class DemoConnection
    {
        public string Name { get; set; } = "";
        public string State { get; set; } = "Déconnecté";
        public string Server { get; set; } = "";
        public string Hub { get; set; } = "";
    }
    public sealed record DemoAdapter(string Name, string State, string Address, string Mac, string Version);
    public sealed record DemoHub(string Name, string Network, string Mode, string Clients, string State);
    public sealed record DemoRule(string Name, string Source, string Target, string Action);
    public sealed record DemoLog(string Time, string Level, string Message);
    public sealed record DemoServer(string Name, string Address, string State, string Clients);

    readonly ObservableCollection<DemoConnection> connections = CreateDemoConnections();

    internal static ObservableCollection<DemoConnection> CreateDemoConnections() => new()
    {
        new() { Name = "Exemple — Bureau", Server = "vpn-a.demo.invalid", Hub = "bureau-demo" },
        new() { Name = "EXEMPLE — MGMT", Server = "vpn-b.demo.invalid", Hub = "mgmt-demo" },
        new() { Name = "CLIENTS — DEV", Server = "vpn-a.demo.invalid", Hub = "clients-demo" },
        new() { Name = "SECOURS — LAB", Server = "vpn-b.demo.invalid", Hub = "secours-demo" }
    };
    readonly ObservableCollection<DemoAdapter> adapters = new()
    {
        new("Kermaria Adapter — BUREAU", "Actif (démo)", "10.10.0.42", "02-AA-BB-CC-01-11", "0.1 mock"),
        new("Kermaria Adapter — MGMT", "Inactif", "—", "02-AA-BB-CC-02-22", "0.1 mock"),
        new("Kermaria Adapter — CLIENTS", "Inactif", "—", "02-AA-BB-CC-03-33", "0.1 mock")
    };
    readonly ObservableCollection<DemoHub> hubs = new()
    {
        new("bureau-demo", "10.10.0.0/24", "L2 virtuel", "2", "Actif"),
        new("mgmt-demo", "10.20.0.0/24", "L3 routé", "0", "En attente"),
        new("clients-demo", "10.30.0.0/24", "L2 virtuel", "0", "En attente")
    };
    readonly ObservableCollection<DemoRule> rules = new()
    {
        new("Personnel", "10.10.0.0/24", "10.20.0.0/24", "Autoriser"),
        new("Invités", "10.30.0.0/24", "10.20.0.0/24", "Refuser"),
        new("Administrateurs", "10.40.0.0/24", "Tous les hubs", "Autoriser")
    };
    readonly ObservableCollection<DemoLog> logs = new()
    {
        new("15:42:30", "INFO", "Démonstration initialisée sans connexion"),
        new("15:42:31", "INFO", "Profils fictifs disponibles"),
        new("15:42:32", "INFO", "Aucun réseau ni service VPN contacté")
    };
    readonly ObservableCollection<DemoServer> servers = new()
    {
        new("VPN-LAB-A", "vpn-a.demo.invalid", "Principal (démo)", "2"),
        new("VPN-LAB-B", "vpn-b.demo.invalid", "Secours (démo)", "0")
    };

    public MockWindow()
    {
        InitializeComponent();
        overviewConnections.ItemsSource = connections;
        connectionsList.ItemsSource = connections;
        overviewAdapters.ItemsSource = adapters;
        networkList.ItemsSource = adapters;
        hubsList.ItemsSource = hubs;
        rulesList.ItemsSource = rules;
        logsList.ItemsSource = logs;
        serversList.ItemsSource = servers;
        connectionsList.SelectedIndex = 0;
        UpdateState();
        ShowPage("overview");
    }

    void WriteLog(string level, string message)
    {
        logs.Insert(0, new DemoLog(DateTime.Now.ToString("HH:mm:ss"), level, message));
    }
    void UpdateState()
    {
        var connected = connections.FirstOrDefault(c => c.State == "Connecté");
        connectionStatus.Text = connected is null ? "Déconnecté — simulation" : "Connecté — simulation";
        connectionStatus.Foreground = connected is null ? System.Windows.Media.Brushes.IndianRed : System.Windows.Media.Brushes.SeaGreen;
        overviewToggle.Content = connected is null ? "Connecter (simulation)" : "Déconnecter (simulation)";
        overviewConnections.Items.Refresh();
        connectionsList.Items.Refresh();
    }
    void ShowPage(string page)
    {
        var items = new (string Key, StackPanel Panel, string Title, string Description)[]
        {
            ("overview", overviewPanel, "Vue d'ensemble", "Statistiques de session fictives"),
            ("connections", connectionsPanel, "Connexions VPN", "Profils et état de connexion simulés"),
            ("hubs", hubsPanel, "Hubs virtuels", "Réseaux L2/L3 fictifs"),
            ("network", networkPanel, "Réseau", "Adaptateurs fictifs, sans modification du système"),
            ("policies", policiesPanel, "Règles d'accès", "ACL de démonstration"),
            ("logs", logsPanel, "Journaux", "Événements uniquement en mémoire"),
            ("settings", settingsPanel, "Paramètres", "Préférences sans effet réel"),
            ("admin", adminPanel, "Administration", "Serveurs et identités fictifs")
        };
        foreach (var item in items) item.Panel.Visibility = item.Key == page ? Visibility.Visible : Visibility.Collapsed;
        var selected = items.FirstOrDefault(i => i.Key == page);
        pageTitle.Text = selected.Title;
        pageDescription.Text = selected.Description;
    }
    void Navigate(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: string page }) ShowPage(page);
    }
    void RefreshDemo(object sender, RoutedEventArgs e)
    {
        WriteLog("INFO", "Actualisation visuelle sans réseau");
        UpdateState();
    }
    void ToggleConnection(object sender, RoutedEventArgs e)
    {
        var current = connections.FirstOrDefault(c => c.State == "Connecté");
        if (current is null) Connect(connections[0]); else Disconnect(current);
    }
    void Connect(DemoConnection value)
    {
        foreach (var item in connections) item.State = "Déconnecté";
        value.State = "Connecté";
        WriteLog("OK", "Connexion simulée : " + value.Name);
        UpdateState();
    }
    void Disconnect(DemoConnection value)
    {
        value.State = "Déconnecté";
        WriteLog("INFO", "Déconnexion simulée : " + value.Name);
        UpdateState();
    }
    void ConnectSelected(object sender, RoutedEventArgs e)
    {
        if (connectionsList.SelectedItem is DemoConnection item) Connect(item);
    }
    void DisconnectSelected(object sender, RoutedEventArgs e)
    {
        if (connectionsList.SelectedItem is DemoConnection item) Disconnect(item);
    }
    void SelectConnection(object sender, SelectionChangedEventArgs e)
    {
        if (connectionsList.SelectedItem is DemoConnection item)
            selectedConnection.Text = "Détails : " + item.Name + " | " + item.Server + " | Hub " + item.Hub + " | " + item.State + " (simulation).";
        else selectedConnection.Text = "Choisir un profil fictif.";
    }
    void AddConnection(object sender, RoutedEventArgs e)
    {
        var id = connections.Count + 1;
        var item = new DemoConnection { Name = "Profil démo " + id, Server = "vpn-a.demo.invalid", Hub = "hub-demo" };
        connections.Add(item);
        connectionsList.SelectedItem = item;
        WriteLog("INFO", "Profil fictif ajouté");
    }
    void AddHub(object sender, RoutedEventArgs e)
    {
        var id = hubs.Count + 1;
        hubs.Add(new DemoHub("hub-demo-" + id, "10.50.0.0/24", "L2 virtuel", "0", "En attente"));
        WriteLog("INFO", "Hub fictif ajouté");
    }
    void AddRule(object sender, RoutedEventArgs e)
    {
        var id = rules.Count + 1;
        rules.Add(new DemoRule("Règle " + id, "10.50.0.0/24", "Tous les hubs", "Refuser"));
        WriteLog("INFO", "Règle fictive ajoutée");
    }
    void ClearLogs(object sender, RoutedEventArgs e) => logs.Clear();
}
