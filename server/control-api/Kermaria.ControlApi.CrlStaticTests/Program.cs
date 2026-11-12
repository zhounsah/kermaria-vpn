using System.Net;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;

// Fixture locale HTTP : les octets ne sont pas une CRL signée ni une preuve de validation PKI.
var fixture = Path.Combine(AppContext.BaseDirectory, "fixture-" + Guid.NewGuid().ToString("N"));
var web = Path.Combine(fixture, "wwwroot");
Directory.CreateDirectory(Path.Combine(web, "crl"));
var settings = new LabSettings(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), "org-lab", Path.Combine(fixture, "audit.jsonl"), 0);
var app = ControlApi.Build([], settings, webRoot: web);
try
{
    await app.StartAsync();
    var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
    using var client = new HttpClient { BaseAddress = new Uri(address), Timeout = TimeSpan.FromSeconds(5) };
    if ((await client.GetAsync("/crl/adcs-home.txt")).StatusCode != HttpStatusCode.Unauthorized)
        throw new Exception("Le fichier absent ne produit pas le statut observé.");
    byte[] bytes = [1, 2, 3, 4, 255];
    await File.WriteAllBytesAsync(Path.Combine(web, "crl", "adcs-home.txt"), bytes);
    using var response = await client.GetAsync("/crl/adcs-home.txt");
    if (response.StatusCode != HttpStatusCode.OK || !(await response.Content.ReadAsByteArrayAsync()).SequenceEqual(bytes))
        throw new Exception("Le fichier créé après démarrage n'est pas servi à l'identique.");
    if ((await client.GetAsync("/api/v1/health")).StatusCode != HttpStatusCode.Unauthorized)
        throw new Exception("L'API anonyme est devenue accessible.");
    Console.WriteLine("PASS: répertoire existant vide 401, fichier ajouté après démarrage 200 et octets identiques, API anonyme 401 (fixture locale).");
}
finally
{
    await app.StopAsync();
    await app.DisposeAsync();
    Directory.Delete(fixture, recursive: true);
}
