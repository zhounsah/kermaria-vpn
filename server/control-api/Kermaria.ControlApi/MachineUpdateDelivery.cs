using System.Text.Json;

// Called only behind the dedicated mTLS listener, after certificate-chain and enrollment checks.
public sealed class MachineUpdateDelivery
{
    private readonly UpdateStore store;
    private readonly UpdateMachineJournal journal;
    private readonly Func<DateTimeOffset, IUpdateOrderSigner> signerFactory;
    private readonly MachineInventoryStore? inventory;
    internal MachineUpdateDelivery(UpdateStore store, UpdateMachineJournal journal, Func<DateTimeOffset, IUpdateOrderSigner> signerFactory, MachineInventoryStore? inventory = null)
    { this.store = store; this.journal = journal; this.signerFactory = signerFactory; this.inventory = inventory; }

    internal SignedUpdateCatalog? Poll(LabState state, string organization, string client, string certificateSha256,
        Uri packageOrigin, DateTimeOffset now)
    {
        using var signer = signerFactory(now); // Missing, expired or ambiguous private key fails closed, including idle polls.
        return store.PollAuthorized(state, journal, signer, organization, client, certificateSha256, packageOrigin, now, inventory);
    }

    internal FileStream OpenPackage(LabState state, string organization, string client, string certificateSha256,
        Uri packageOrigin, long revision, string version, string sha256, DateTimeOffset now)
    {
        using var signer = signerFactory(now);
        return store.OpenAuthorizedPackage(state, journal, organization, client, certificateSha256,
            packageOrigin, revision, version, sha256, now, inventory);
    }

    internal static Uri PackageUri(Uri origin, long revision, UpdatePackage package)
    {
        if (origin.Scheme != Uri.UriSchemeHttps || origin.UserInfo.Length != 0 || origin.Query.Length != 0 ||
            origin.Fragment.Length != 0 || origin.AbsolutePath != "/" || revision <= 0 ||
            !UpdateAuthority.ValidProductVersion(package.Version) || !UpdateStore.ValidSigner(package.Sha256))
            throw new InvalidDataException("Origine de paquet invalide.");
        return new Uri(origin, $"/machine/v1/updates/packages/{revision}/{package.Version}/{package.Sha256}.msi");
    }

    internal static bool OrderMatches(SignedUpdateCatalog envelope, MachineOrderBinding binding,
        UpdatePackage package, Uri expectedUri, DateTimeOffset now)
    {
        try
        {
            using var document = JsonDocument.Parse(Convert.FromBase64String(envelope.Payload));
            var payload = document.RootElement;
            var item = payload.GetProperty("package");
            return payload.GetProperty("clientId").GetString() == binding.ClientId &&
                payload.GetProperty("deploymentId").GetString() == binding.DeploymentId &&
                payload.GetProperty("sequence").GetInt64() == binding.Sequence &&
                payload.GetProperty("packageSequence").GetInt64() == package.Sequence &&
                binding.Sequence >= package.Sequence &&
                payload.GetProperty("version").GetString() == package.Version &&
                payload.GetProperty("expiresAt").GetDateTimeOffset() > now &&
                payload.GetProperty("notBefore").GetDateTimeOffset() <= now &&
                item.GetProperty("url").GetString() == expectedUri.AbsoluteUri &&
                item.GetProperty("sha256").GetString() == package.Sha256 &&
                item.GetProperty("size").GetInt64() == package.Size &&
                item.GetProperty("signature").GetString() == package.Signature;
        }
        catch (Exception e) when (e is JsonException or FormatException or KeyNotFoundException or InvalidOperationException)
        { return false; }
    }
}
