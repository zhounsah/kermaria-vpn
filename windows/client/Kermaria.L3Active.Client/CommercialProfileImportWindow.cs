using System;
using System.ComponentModel;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Kermaria.ServiceProtocol;
using Microsoft.Win32;

namespace Kermaria.L3Active.Client;

internal sealed class CommercialProfileImportWindow : Window
{
    private readonly Func<string, CommercialProfileImportInput, Task<Response>> send;
    private readonly TextBox file = new() { IsReadOnly = true, MinWidth = 300 };
    private readonly TextBox httpProxy = new() { MaxLength = 21, Margin = new Thickness(0, 4, 0, 0) };
    private readonly TextBox crl = new() { MaxLength = 2048, Margin = new Thickness(0, 4, 0, 0) };
    private readonly Button browse = new() { Content = "Parcourir…", Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(10, 4, 10, 4) };
    private readonly Button verify = new() { Content = "Vérifier", IsDefault = true, Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0) };
    private readonly Button modify = new() { Content = "Modifier", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed };
    private readonly Button import = new() { Content = "Importer", Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(8, 0, 0, 0), Visibility = Visibility.Collapsed };
    private readonly Button cancel = new() { Content = "Annuler", IsCancel = true, Padding = new Thickness(12, 6, 12, 6) };
    private readonly TextBlock status = new() { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 12, 0, 0) };
    private readonly StackPanel reviewPanel = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 16, 0, 0) };
    private readonly TextBlock summary = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock fingerprints = new() { TextWrapping = TextWrapping.Wrap };
    private readonly StackPanel grantConfirmation = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 10, 0, 0) };
    private readonly TextBox expectedGrantFingerprint = new() { MaxLength = 64 };
    private readonly CheckBox approve = new() { Content = "J’approuve l’origine du fichier, le serveur et l’autorité indiqués ci-dessus.", Margin = new Thickness(0, 12, 0, 0) };
    private readonly DispatcherTimer expiryTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private CommercialProfileImportReview? review;
    private bool busy;

    internal CommercialProfileImportWindow(Func<string, CommercialProfileImportInput, Task<Response>>? send = null)
    {
        this.send = send ?? ((operation, input) => ActivePipe.Send(operation, profileImport: input));
        Title = "Importer un profil de connexion"; Width = 650; Height = 700; MinWidth = 520; MinHeight = 480;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        var root = new DockPanel { Margin = new Thickness(20) }; Content = root;
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        DockPanel.SetDock(buttons, Dock.Bottom); root.Children.Add(buttons);
        buttons.Children.Add(cancel); buttons.Children.Add(modify); buttons.Children.Add(verify); buttons.Children.Add(import);
        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
        root.Children.Add(scroll);
        var panel = new StackPanel(); scroll.Content = panel;
        panel.Children.Add(new TextBlock { Text = "Choisissez un fichier de profil fourni par votre administrateur. Vérifiez ses informations avant de l’importer.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 16) });
        panel.Children.Add(new TextBlock { Text = "Fichier de profil JSON" });
        var fileRow = new DockPanel { Margin = new Thickness(0, 4, 0, 12) }; DockPanel.SetDock(browse, Dock.Right); fileRow.Children.Add(browse); fileRow.Children.Add(file); panel.Children.Add(fileRow);
        panel.Children.Add(new TextBlock { Text = "URL de révocation CRL (HTTP, facultative)" }); panel.Children.Add(crl);
        panel.Children.Add(new TextBlock { Text = "Pour un fichier brut sans configuration de révocation, fournissez l’URL CRL indiquée par votre administrateur.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0) });
        panel.Children.Add(new TextBlock { Text = ClientLanguage.Text("Proxy HTTP CONNECT (IPv4:port, facultatif)", "HTTP CONNECT proxy (IPv4:port, optional)"), Margin = new Thickness(0, 12, 0, 0) });
        panel.Children.Add(httpProxy);
        panel.Children.Add(status); panel.Children.Add(reviewPanel);
        reviewPanel.Children.Add(new TextBlock { Text = "Informations à vérifier", FontWeight = FontWeights.SemiBold, FontSize = 16, Margin = new Thickness(0, 0, 0, 8) });
        reviewPanel.Children.Add(summary);
        reviewPanel.Children.Add(new TextBlock { Text = "L’origine de ce fichier n’est pas authentifiée par l’import. Vérifiez le serveur et l’autorité auprès de votre administrateur. La chaîne TLS et la révocation restent contrôlées lors de la connexion.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) });
        reviewPanel.Children.Add(new Expander { Header = "Empreintes SHA-256", Content = fingerprints, IsExpanded = true, Margin = new Thickness(0, 10, 0, 0) });
        var grantLabel = ClientLanguage.Text("Empreinte SHA-256 de la clé de signature L3 obtenue auprès de l’administrateur",
            "SHA-256 of the L3 signing key obtained from the administrator");
        grantConfirmation.Children.Add(new TextBlock { Text = grantLabel, TextWrapping = TextWrapping.Wrap });
        System.Windows.Automation.AutomationProperties.SetName(expectedGrantFingerprint, grantLabel);
        grantConfirmation.Children.Add(expectedGrantFingerprint);
        reviewPanel.Children.Add(grantConfirmation);
        reviewPanel.Children.Add(approve);
        reviewPanel.Children.Add(new TextBlock { Text = "L’import ne lance aucune connexion VPN.", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) });

        browse.Click += (_, _) => ChooseFile();
        verify.Click += async (_, _) => await VerifyAsync();
        modify.Click += (_, _) => ResetReview();
        import.Click += async (_, _) => await ImportAsync();
        approve.Checked += (_, _) => UpdateControls(); approve.Unchecked += (_, _) => UpdateControls();
        expectedGrantFingerprint.TextChanged += (_, _) => UpdateControls();
        expiryTimer.Tick += (_, _) => CheckExpiry();
        Closing += OnClosing;
        Closed += (_, _) => expiryTimer.Stop();
        UpdateControls();
    }

    private void ChooseFile()
    {
        var dialog = new OpenFileDialog { Title = "Choisir un profil de connexion", Filter = "Profil JSON (*.json)|*.json", CheckFileExists = true, Multiselect = false };
        if (dialog.ShowDialog(this) == true) file.Text = dialog.FileName;
    }

    private async Task VerifyAsync()
    {
        if (busy || review is not null) return;
        string proxyText = httpProxy.Text.Trim();
        var proxy = CommercialProfileHttpProxy.Parse(proxyText);
        if (proxyText.Length != 0 && proxy is null)
        { status.Text = ClientLanguage.Text("Saisissez une adresse IPv4 et un port pour le proxy HTTP CONNECT.", "Enter an IPv4 address and port for the HTTP CONNECT proxy."); return; }
        var input = new CommercialProfileImportInput(FilePath: file.Text.Trim(), CrlUrl: string.IsNullOrWhiteSpace(crl.Text) ? null : crl.Text.Trim(),
            SupportsHttpProxyReview: proxy is not null, HttpProxy: proxy);
        try { input.Validate("ReviewCommercialProfile"); }
        catch (Exception e) when (e is System.IO.InvalidDataException or ArgumentException or NotSupportedException)
        { status.Text = "Choisissez un fichier JSON local et, si nécessaire, une URL CRL HTTP valide."; return; }
        busy = true; status.Text = "Vérification du profil…"; UpdateControls();
        try
        {
            Response response = await send("ReviewCommercialProfile", input);
            if (response is { Result: "import_refused", ImportError: "endpoint_review_required" })
                response = await send("ReviewCommercialProfile", input with { SupportsEndpointPins = true });
            if (response is { Result: "import_refused", ImportError: "endpoint_pin_set_review_required" })
                response = await send("ReviewCommercialProfile", input with { SupportsEndpointPins = true, SupportsEndpointPinSets = true });
            if (response is { Result: "import_refused", ImportError: "http_proxy_review_required" or "wss_review_required" })
                response = await send("ReviewCommercialProfile", input with
                    { SupportsEndpointPins = true, SupportsEndpointPinSets = true, SupportsHttpProxyReview = true, SupportsWssReview = true });
            if (response is { Result: "import_refused", ImportError: "password_grant_review_required" })
                response = await send("ReviewCommercialProfile", input with
                    { SupportsEndpointPins = true, SupportsEndpointPinSets = true, SupportsHttpProxyReview = true,
                        SupportsWssReview = true, SupportsPasswordGrantReview = true });
            if (response.Result != "import_reviewed" || response.ImportReview is null)
            { status.Text = ErrorMessage(response.ImportError); return; }
            if (!ActiveProtocol.ValidEndpointReview(response.ImportReview) ||
                response.ImportReview.HttpProxy is { } reviewed && !reviewed.IsValid() ||
                proxy is not null && response.ImportReview.HttpProxy != proxy)
                throw new System.IO.InvalidDataException("Revue des cibles ou du proxy invalide.");
            review = response.ImportReview;
            summary.Text = $"Profil : {review.Name}\nServeur : {review.Server}\nOrganisation : {review.Organization}\nHub : {review.Hub}\nAuthentification : {(review.Authentication == "DirectoryPassword" ? "Compte VPN et mot de passe" : "Certificat client déjà provisionné")}\nEthernet / DHCP : {(review.EthernetDhcp ? "oui" : "non")}\nAutorité racine : {review.RootSubject}\nURL CRL : {review.CrlUrl}\nRevue valable jusqu’au : {review.ExpiresAt.ToLocalTime():g}";
            if (review.WssEndpoint is { } wss)
                summary.Text += "\n" + ClientLanguage.Text("Transport WSS de données", "WSS data transport") + $" · {wss.AbsoluteUri}";
            if (review.HttpProxy is { } reviewedProxy)
                summary.Text += "\n" + ClientLanguage.Text("Proxy HTTP CONNECT sans authentification", "Unauthenticated HTTP CONNECT proxy") +
                    $" : {reviewedProxy.Address}:{reviewedProxy.Port}";
            string serverPins = review.Endpoints is { } endpoints
                ? string.Join("\n\n", endpoints.Select((endpoint, index) =>
                    $"Cible {(index == 0 ? "principale" : "de secours")} {endpoint.Address}:{endpoint.Port}\n{endpoint.ServerCertificateSha256}" +
                    (endpoint.AdditionalServerCertificateSha256 is { } pins ? "\n" + string.Join("\n", pins) : "")))
                : $"Certificat du serveur : {review.ServerCertificateSha256}";
            fingerprints.Text = $"Autorité racine : {review.RootSha256}\n\n{serverPins}\n\nProfil : {review.ProfileHash}";
            expectedGrantFingerprint.Clear();
            if (review.PasswordGrantKeySha256 is { } grantFingerprint)
                fingerprints.Text += "\n\n" + ClientLanguage.Text("Clé de signature des droits L3", "L3 rights signing key") + $" : {grantFingerprint}";
            if (review.ClientCertificateAuthority is { } clientAuthority)
            {
                summary.Text += $"\nAutorité du certificat client : {clientAuthority.Subject}\nURL CRL du certificat client : {clientAuthority.CrlUrl}";
                fingerprints.Text += $"\nAutorité du certificat client : {clientAuthority.IssuerSha256}";
            }
            approve.IsChecked = false; status.Text = "Vérifiez ces informations auprès de votre administrateur avant d’approuver.";
            expiryTimer.Start(); CheckExpiry();
        }
        catch (Exception) { status.Text = "Vérification indisponible. Réessayez ou contactez votre administrateur."; }
        finally { busy = false; UpdateControls(); }
    }

    private async Task ImportAsync()
    {
        if (busy || review is null || approve.IsChecked != true || !GrantFingerprintConfirmed()) return;
        if (DateTimeOffset.UtcNow >= review.ExpiresAt) { CheckExpiry(); return; }
        busy = true; status.Text = "Import du profil…"; UpdateControls();
        try
        {
            Response response = await send("ImportCommercialProfile", new CommercialProfileImportInput(ReviewToken: review.Token,
                ConfirmPasswordGrantKeySha256: review.PasswordGrantKeySha256 is null ? null : expectedGrantFingerprint.Text));
            if (response.Result == "profile_imported") { expiryTimer.Stop(); busy = false; DialogResult = true; return; }
            status.Text = ErrorMessage(response.ImportError);
            approve.IsChecked = false; expiryTimer.Stop(); review = null; reviewPanel.Visibility = Visibility.Collapsed;
        }
        catch (Exception) { approve.IsChecked = false; expiryTimer.Stop(); review = null; status.Text = "Résultat de l’import indisponible. Vérifiez la liste des profils avant de réessayer."; }
        finally { busy = false; UpdateControls(); }
    }

    private void ResetReview()
    {
        if (busy) return;
        expiryTimer.Stop(); review = null; approve.IsChecked = false; status.Text = "Modifiez les informations puis vérifiez à nouveau le profil."; UpdateControls();
    }

    private void CheckExpiry()
    {
        if (review is null || DateTimeOffset.UtcNow < review.ExpiresAt) return;
        expiryTimer.Stop(); approve.IsChecked = false;
        status.Text = "La revue a expiré. Cliquez sur Modifier puis vérifiez à nouveau le profil.";
        UpdateControls();
    }

    private void UpdateControls()
    {
        bool reviewed = review is not null;
        bool valid = reviewed && DateTimeOffset.UtcNow < review!.ExpiresAt;
        file.IsEnabled = !busy && !reviewed; browse.IsEnabled = !busy && !reviewed; crl.IsEnabled = !busy && !reviewed; httpProxy.IsEnabled = !busy && !reviewed;
        verify.Visibility = reviewed ? Visibility.Collapsed : Visibility.Visible; verify.IsEnabled = !busy; verify.IsDefault = !reviewed && !busy;
        modify.Visibility = reviewed ? Visibility.Visible : Visibility.Collapsed; modify.IsEnabled = !busy;
        grantConfirmation.Visibility = review?.PasswordGrantKeySha256 is null ? Visibility.Collapsed : Visibility.Visible;
        expectedGrantFingerprint.IsEnabled = !busy && valid;
        import.Visibility = reviewed ? Visibility.Visible : Visibility.Collapsed;
        import.IsEnabled = !busy && valid && approve.IsChecked == true && GrantFingerprintConfirmed(); import.IsDefault = import.IsEnabled;
        approve.IsEnabled = !busy && valid; cancel.IsEnabled = !busy;
        reviewPanel.Visibility = reviewed ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnClosing(object? sender, CancelEventArgs e) { if (busy) e.Cancel = true; }

    private bool GrantFingerprintConfirmed() => review?.PasswordGrantKeySha256 is not { } expected ||
        (CommercialProfileImportInput.ValidFingerprint(expectedGrantFingerprint.Text) &&
            string.Equals(expectedGrantFingerprint.Text, expected, StringComparison.OrdinalIgnoreCase));

    private static string ErrorMessage(string? code) => code switch
    {
        "invalid_profile" => "Le fichier de profil est invalide ou ne peut pas être accepté.",
        "revocation_required" => "Une URL CRL de révocation est nécessaire. Demandez-la à votre administrateur.",
        "configuration_changed" => "La configuration a changé. Vérifiez à nouveau le profil avant de l’importer.",
        "import_unavailable" => "L’import est indisponible. Réessayez ou contactez votre administrateur.",
        "review_expired" => "La revue a expiré. Vérifiez à nouveau le profil avant de l’importer.",
        "profile_exists" => "Ce profil existe déjà.",
        "endpoint_review_required" => "La revue doit afficher les certificats de toutes les cibles TLS.",
        "endpoint_pin_set_review_required" => "La revue doit afficher toutes les empreintes de chaque cible TLS.",
        "wss_review_required" => ClientLanguage.Text("La revue doit afficher la cible WSS.", "Review must show the WSS target."),
        "http_proxy_review_required" => ClientLanguage.Text("La revue doit afficher le proxy HTTP CONNECT.", "Review must show the HTTP CONNECT proxy."),
        "http_proxy_conflict" => ClientLanguage.Text("Le proxy saisi diffère de celui indiqué dans le fichier de profil.", "The proxy entered differs from the proxy in the profile file."),
        "password_grant_review_required" => ClientLanguage.Text("La revue doit afficher la clé de signature des droits L3.", "Review must show the L3 rights signing key."),
        "password_grant_key_not_confirmed" => ClientLanguage.Text("L’empreinte de la clé de signature L3 diffère. Demandez à l’administrateur de vérifier le profil.", "The L3 signing key fingerprint differs. Ask your administrator to check the profile."),
        _ => "L’opération a été refusée ou sa réponse est invalide. Contactez votre administrateur."
    };
}
