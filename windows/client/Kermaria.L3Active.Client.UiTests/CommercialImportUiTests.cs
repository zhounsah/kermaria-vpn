using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using Kermaria.L3Active.Client;
using Kermaria.ServiceProtocol;

internal static class CommercialImportUiTests
{
    const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
    static T Get<T>(object target, string name) => (T)target.GetType().GetField(name, Private)!.GetValue(target)!;
    static void Set(object target, string name, object value) => target.GetType().GetField(name, Private)!.SetValue(target, value);
    static object? Call(object target, string name) => target.GetType().GetMethod(name, Private)!.Invoke(target, null);
    internal static void Preview(Window owner)
    {
        var review = new CommercialProfileImportReview(new string('A', 64), DateTimeOffset.UtcNow.AddMinutes(2), "fixture",
            "Connexion Ethernet LAB_ONLY", "vpn.example.test", "organisation-test", "reseau-test", "DirectoryPassword", true,
            "CN=Autorité de démonstration LAB_ONLY", new string('B', 64), new string('C', 64), new string('D', 64), "http://crl.example.test/root.crl");
        var dialog = new CommercialProfileImportWindow((operation, _) => Task.FromResult(
            new Response(1, "ACTIVE_CANDIDATE", "Idle", operation == "ReviewCommercialProfile" ? "import_reviewed" : "import_refused", null,
                ImportReview: operation == "ReviewCommercialProfile" ? review : null, ImportError: operation == "ReviewCommercialProfile" ? null : "import_unavailable")))
            { Owner = owner, Title = "LAB_ONLY — Assistant d’import — aucun IPC ni VPN" };
        Get<TextBox>(dialog, "file").Text = @"C:\LAB_ONLY\profil-exemple.json";
        Get<TextBox>(dialog, "crl").Text = review.CrlUrl;
        ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
        dialog.ShowDialog();
    }
    internal static void RunProxy()
    {
        int checks = 0;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Import CONNECT WPF check {checks} failed"); }
        var proxy = new CommercialProfileHttpProxy("192.0.2.42", 8080);
        const string pin = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
        var review = new CommercialProfileImportReview(new string('A', 64), DateTimeOffset.UtcNow.AddMinutes(1), "fixture",
            "LAB_ONLY", "vpn.example.test", "org", "hub", "DirectoryPassword", true, "CN=LAB_ONLY root",
            new string('B', 64), pin, new string('D', 64), "http://crl.example.test/root.crl",
            Endpoints: [new("192.0.2.20", 443, pin)], HttpProxy: proxy);
        var requests = new List<CommercialProfileImportInput>();
        var dialog = new CommercialProfileImportWindow((operation, input) =>
        {
            input.Validate(operation);
            requests.Add(input);
            return Task.FromResult(input.SupportsHttpProxyReview
                ? new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: review)
                : new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_refused", null, ImportError: "http_proxy_review_required"));
        });
        try
        {
            Get<TextBox>(dialog, "file").Text = @"C:\fixture.json";
            var field = Get<TextBox>(dialog, "httpProxy");
            field.Text = "proxy.example.test:8080";
            ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
            Check(requests.Count == 0);
            field.Text = "192.0.2.43:8080";
            ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
            Check(requests is [{ HttpProxy.Address: "192.0.2.43" }] && Get<StackPanel>(dialog, "reviewPanel").Visibility == Visibility.Collapsed);
            field.Text = "192.0.2.42:8080";
            ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
            Check(requests.Count == 2 && requests[1].HttpProxy == proxy && !field.IsEnabled && !Get<Button>(dialog, "import").IsEnabled);
            Check(Get<TextBlock>(dialog, "summary").Text.Contains("192.0.2.42:8080") &&
                Get<TextBlock>(dialog, "fingerprints").Text.Contains("192.0.2.20:443"));
            Call(dialog, "ResetReview");
            field.Clear();
            ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
            Check(requests.Count == 4 && !requests[2].SupportsHttpProxyReview && requests[3].SupportsHttpProxyReview &&
                !field.IsEnabled && Get<TextBlock>(dialog, "summary").Text.Contains("192.0.2.42:8080"));
            Call(dialog, "ResetReview");
            review = review with { WssEndpoint = new Uri("wss://vpn.example.test/kermaria/data/v1") };
            ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
            Check(requests.Count == 6 && requests[5].SupportsWssReview &&
                Get<TextBlock>(dialog, "summary").Text.Contains(review.WssEndpoint.AbsoluteUri));
            Console.WriteLine($"PASS : {checks} WPF CONNECT import checks; injected service, no window shown, no IPC.");
        }
        finally { dialog.Close(); }
    }

    internal static void Run(Window owner)
    {
        int checks = 0; var calls = new List<string>(); bool refuse = true;
        void Check(bool ok) { checks++; if (!ok) throw new Exception($"Import WPF check {checks} failed"); }
        var review = new CommercialProfileImportReview(new string('A', 64), DateTimeOffset.UtcNow.AddMinutes(1), "fixture",
            "LAB_ONLY", "vpn.example.test", "org", "hub", "DirectoryPassword", true, "CN=LAB_ONLY root",
            new string('B', 64), new string('C', 64), new string('D', 64), "http://crl.example.test/root.crl");
        Task<Response> Send(string operation, CommercialProfileImportInput input)
        {
            input.Validate(operation); calls.Add(operation);
            if (operation == "ReviewCommercialProfile") return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: review));
            Check(input.FilePath is null && input.CrlUrl is null && input.ReviewToken == review.Token);
            return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", refuse ? "import_refused" : "profile_imported", null, ImportError: refuse ? "configuration_changed" : null));
        }
        var dialog = new CommercialProfileImportWindow(Send) { Owner = owner, Title = "LAB_ONLY — import contract — NO IPC" };
        Exception? failure = null;
        owner.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(() =>
        {
            try
            {
                Check(!Get<Button>(dialog, "import").IsEnabled);
                Get<TextBox>(dialog, "file").Text = @"C:\fixture.json";
                Get<TextBox>(dialog, "crl").Text = review.CrlUrl;
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Check(calls.SequenceEqual(new[] { "ReviewCommercialProfile" }));
                Check(Get<TextBlock>(dialog, "summary").Text.Contains(review.Server));
                Check(!Get<Button>(dialog, "import").IsEnabled);
                Check(!Get<TextBox>(dialog, "crl").IsEnabled && !Get<Button>(dialog, "browse").IsEnabled);
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
                Check(calls.Count == 1); // No consent, no import call.
                Set(dialog, "review", review with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1) });
                Call(dialog, "CheckExpiry");
                Check(!Get<Button>(dialog, "import").IsEnabled && !Get<CheckBox>(dialog, "approve").IsEnabled);
                Call(dialog, "ResetReview");
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Get<CheckBox>(dialog, "approve").IsChecked = true;
                Check(Get<Button>(dialog, "import").IsEnabled);
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
                Check(!Get<Button>(dialog, "import").IsEnabled && Get<Button>(dialog, "verify").IsVisible);
                Check(Get<CheckBox>(dialog, "approve").IsChecked == false);
                refuse = false;
                ((Task)Call(dialog, "VerifyAsync")!).GetAwaiter().GetResult();
                Get<CheckBox>(dialog, "approve").IsChecked = true;
                ((Task)Call(dialog, "ImportAsync")!).GetAwaiter().GetResult();
            }
            catch (Exception error) { failure = error; dialog.DialogResult = false; }
        }));
        bool? result = dialog.ShowDialog();
        if (failure is not null) throw failure;
        Check(result == true);
        Check(calls.Count(operation => operation == "ImportCommercialProfile") == 2);
        Check(calls.All(operation => operation is "ReviewCommercialProfile" or "ImportCommercialProfile"));
        var setReview = review with { Endpoints = [
            new("192.0.2.20", 443, new string('C', 64), [new string('E', 64)]),
            new("192.0.2.21", 443, new string('F', 64), [new string('1', 64), new string('2', 64)])] };
        var requests = new List<CommercialProfileImportInput>();
        var setDialog = new CommercialProfileImportWindow((operation, input) =>
        {
            requests.Add(input);
            return Task.FromResult(input.SupportsEndpointPinSets
                ? new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null, ImportReview: setReview)
                : new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_refused", null, ImportError: "endpoint_pin_set_review_required"));
        });
        Get<TextBox>(setDialog, "file").Text = @"C:\fixture.json";
        ((Task)Call(setDialog, "VerifyAsync")!).GetAwaiter().GetResult();
        string displayed = Get<TextBlock>(setDialog, "fingerprints").Text;
        Check(requests.Count == 2 && !requests[0].SupportsEndpointPins && !requests[0].SupportsEndpointPinSets &&
            requests[1].SupportsEndpointPins && requests[1].SupportsEndpointPinSets);
        Check(setReview.Endpoints!.All(endpoint => displayed.Contains(endpoint.ServerCertificateSha256) &&
            endpoint.AdditionalServerCertificateSha256!.All(displayed.Contains)));
        Check(!Get<Button>(setDialog, "import").IsEnabled);
        setDialog.Close();
        int failures = 0;
        var failedDialog = new CommercialProfileImportWindow((_, _) =>
        {
            failures++;
            return Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_refused", null, ImportError: "invalid_profile"));
        });
        Get<TextBox>(failedDialog, "file").Text = @"C:\fixture.json";
        ((Task)Call(failedDialog, "VerifyAsync")!).GetAwaiter().GetResult();
        Check(failures == 1 && !Get<Button>(failedDialog, "import").IsEnabled);
        failedDialog.Close();
        var malformedDialog = new CommercialProfileImportWindow((_, _) => Task.FromResult(new Response(1, "ACTIVE_CANDIDATE", "Idle", "import_reviewed", null,
            ImportReview: setReview with { Endpoints = [setReview.Endpoints![0] with { AdditionalServerCertificateSha256 = [] }] })));
        Get<TextBox>(malformedDialog, "file").Text = @"C:\fixture.json";
        ((Task)Call(malformedDialog, "VerifyAsync")!).GetAwaiter().GetResult();
        Check(!Get<Button>(malformedDialog, "import").IsEnabled && Get<StackPanel>(malformedDialog, "reviewPanel").Visibility == Visibility.Collapsed);
        malformedDialog.Close();
        Console.WriteLine($"PASS : {checks} native import WPF checks; destination, consent, expiry, immutable review, conflict/review again, modal success; injected service only, no UAC/IPC/VPN.");
    }
}
