using System.ComponentModel;

namespace Kermaria.Client.Preferences;

// One instance per view; weak subscription avoids retaining detached views.
public sealed class Localization : INotifyPropertyChanged
{
    private readonly ClientPreferences preferences;
    public event PropertyChangedEventHandler? PropertyChanged;
    public Localization(ClientPreferences preferences)
    {
        this.preferences = preferences;
        System.ComponentModel.PropertyChangedEventManager.AddHandler(preferences, Changed, nameof(ClientPreferences.Language));
    }
    private void Changed(object? sender, PropertyChangedEventArgs e) => PropertyChanged?.Invoke(this, new("Item[]"));
    public string this[string key] => Strings.TryGetValue(key, out var pair) ? (preferences.Language == "en" ? pair.En : pair.Fr) : key;
    private static readonly Dictionary<string, (string Fr, string En)> Strings = new()
    {
        ["Security"] = ("Sécurité", "Security"), ["SecurityIntro"] = ("Le service ne fournit pas les détails de sécurité de la session.", "The service does not provide session security details."),
        ["Identity"] = ("Identité et certificat de session", "Session identity and certificate"), ["Revocation"] = ("État de révocation", "Revocation status"), ["Cipher"] = ("Chiffrement négocié", "Negotiated cipher"),
        ["Authentication"] = ("Authentification de la session", "Session authentication"),
        ["ClientCertificate"] = ("Certificat client", "Client certificate"), ["ClientCertificateExpiry"] = ("Expiration du certificat client", "Client certificate expiry"),
        ["ServerCertificate"] = ("Certificat serveur", "Server certificate"), ["ServerChain"] = ("Chaîne du certificat serveur", "Server certificate chain"),
        ["QuicTls"] = ("QUIC / TLS négocié", "Negotiated QUIC / TLS"), ["SignedPolicy"] = ("Politique signée", "Signed policy"),
        ["RecentDenials"] = ("Derniers refus", "Recent denials"),
        ["SecurityNote"] = ("L’état de connexion provient du service. Cette page ne vérifie pas indépendamment la sécurité de la session.", "Connection state comes from the service. This page does not independently verify session security."),
        ["Unavailable"] = ("Non disponible", "Not available"), ["Notifications"] = ("Notifications", "Notifications"),
        ["NotificationsIntro"] = ("Les notifications suivent les changements d’état observés. Windows peut les masquer selon ses paramètres.", "Notifications follow observed state changes. Windows may suppress them depending on its settings."),
        ["EnableNotifications"] = ("Activer les notifications Windows", "Enable Windows notifications"), ["Save"] = ("Enregistrer", "Save"),
        ["History"] = ("Historique de cette session", "Current session history"), ["HistoryNote"] = ("Événements observés localement depuis le démarrage ; aucun historique durable. Une notification Windows n’est pas garantie.", "Events observed locally since startup; no persistent history. Windows notification delivery is not guaranteed."),
        ["NoEvents"] = ("Aucun changement d’état observé.", "No state change observed."), ["Time"] = ("Heure locale", "Local time"), ["Event"] = ("État observé", "Observed state"),
        ["Settings"] = ("Paramètres", "Settings"), ["SettingsIntro"] = ("Choisissez la langue, le thème et le comportement à la fermeture, puis enregistrez vos préférences.", "Choose the language, theme and close behavior, then save your preferences."),
        ["Language"] = ("Langue", "Language"), ["French"] = ("Français", "French"), ["English"] = ("Anglais", "English"), ["Theme"] = ("Thème", "Theme"),
        ["System"] = ("Système", "System"), ["Light"] = ("Clair", "Light"), ["Dark"] = ("Sombre", "Dark"), ["Close"] = ("À la fermeture", "On close"),
        ["Ask"] = ("Demander", "Ask"), ["Exit"] = ("Quitter", "Exit"), ["Tray"] = ("Réduire dans la zone de notification", "Minimize to the notification area"),
        ["Advanced"] = ("Connexion automatique", "Automatic connection"), ["AlwaysOn"] = ("Always On : non disponible", "Always On: not available"), ["Reconnect"] = ("Reconnexion automatique : non disponible", "Automatic reconnection: not available"),
        ["SecondaryServer"] = ("Serveur secondaire : inactif — aucun contrat opérationnel", "Secondary server: inactive — no operational contract"),
        ["ConnectionPreferences"] = ("Préférences de connexion : inactives — aucun contrat opérationnel", "Connection preferences: inactive — no operational contract"),
        ["About"] = ("À propos", "About"), ["AboutIntro"] = ("Kermaria VPN — client Windows de laboratoire", "Kermaria VPN — Windows laboratory client"),
        ["Version"] = ("Version de l’assembly", "Assembly version"), ["InfoVersion"] = ("Version informative", "Informational version"), ["Runtime"] = ("Runtime", "Runtime"), ["OperatingSystem"] = ("Système", "Operating system"),
        ["DiagnosticsNote"] = ("Versions du service et du pilote : non disponibles via l’IPC MVP. Aucun secret ni profil n’est affiché.", "Service and driver versions: not available through the MVP IPC. No secrets or profiles are displayed."),
        ["ServiceVersion"] = ("Version du service", "Service version"), ["DriverVersion"] = ("Version du pilote", "Driver version"),
        ["Licenses"] = ("Licences et dépendances", "Licenses and dependencies"), ["LicenseNote"] = ("La licence du produit n’est pas indiquée dans cette version. Un inventaire indicatif des dépendances figure dans docs/DEPENDANCES_LICENCES.md ; il ne constitue pas une liste de notices vérifiée pour la distribution.", "The product license is not specified in this version. An indicative dependency inventory is available in docs/DEPENDANCES_LICENCES.md; it is not a verified distribution notices list."),
        ["Adapters"] = ("Adaptateurs réseau", "Network adapters"), ["AdaptersIntro"] = ("Miniports Kermaria LAB_ONLY présents, inventoriés localement en lecture seule.", "Present Kermaria LAB_ONLY miniports, inventoried locally in read-only mode."),
        ["Refresh"] = ("Actualiser", "Refresh"), ["AdapterName"] = ("Nom Windows", "Windows name"), ["AdapterState"] = ("État Windows", "Windows state"), ["AdapterId"] = ("Identifiant d’interface", "Interface identifier"),
        ["AdapterIp"] = ("Adresses IP locales", "Local IP addresses"), ["AdapterMac"] = ("Adresse MAC", "MAC address"),
        ["AdapterPnp"] = ("Identifiant d’instance PnP", "PnP instance identifier"), ["AdapterDriver"] = ("Version du pilote", "Driver version"),
        ["AdapterNote"] = ("L’état Windows de l’adaptateur ne prouve pas une connexion VPN.", "The Windows adapter state does not prove a VPN connection."),
        ["InventoryUnavailable"] = ("Inventaire indisponible : lecture Windows impossible ou résultat ambigu.", "Inventory unavailable: Windows read failed or the result was ambiguous."),
        ["InventoryPartial"] = ("Inventaire incomplet : certaines entrées ne sont pas lisibles.", "Inventory incomplete: some entries could not be read."),
        ["InventoryEmpty"] = ("Aucun adaptateur Kermaria détecté.", "No Kermaria adapter detected."), ["InventoryFound"] = ("Adaptateurs détectés", "Adapters found"),
        ["Metrics"] = ("Télémétrie de session", "Session telemetry"), ["MetricsNote"] = ("L’IPC MVP ne fournit aucune mesure de trafic, durée ou latence.", "The MVP IPC provides no traffic, duration or latency measurements."),
        ["Sent"] = ("Émis", "Sent"), ["Received"] = ("Reçus", "Received"), ["Duration"] = ("Durée", "Duration"), ["Latency"] = ("Latence", "Latency"),
        ["Saved"] = ("Préférences enregistrées localement.", "Preferences saved locally."), ["SaveFailed"] = ("Enregistrement impossible. Vérifiez l’accès au dossier local.", "Could not save. Check access to the local folder."), ["LoadFailed"] = ("Préférences illisibles : valeurs par défaut utilisées.", "Preferences could not be read; defaults are in use."),
        ["Connected"] = ("Connexion confirmée par le service", "Connection confirmed by the service"), ["Disconnected"] = ("Déconnecté", "Disconnected"), ["Connecting"] = ("Connexion en cours", "Connecting"),
        ["Disconnecting"] = ("Déconnexion en cours", "Disconnecting"), ["Error"] = ("Erreur signalée par le service", "Error reported by the service"), ["Quarantine"] = ("Session en quarantaine", "Session quarantined"), ["UnavailableState"] = ("État VPN indisponible", "VPN state unavailable"),
        ["Up"] = ("Actif", "Up"), ["Down"] = ("Inactif", "Down"), ["Testing"] = ("En test", "Testing"), ["Unknown"] = ("Inconnu", "Unknown"), ["Dormant"] = ("En veille", "Dormant"), ["NotPresent"] = ("Absent", "Not present"), ["LowerLayerDown"] = ("Couche inférieure inactive", "Lower layer down")
    };
}
