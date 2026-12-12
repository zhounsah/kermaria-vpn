using System.Security.Cryptography;
using System.Text.Json;
using Kermaria.Configuration;

public static partial class CommercialPolicyAuthoringApi
{
    private sealed record PasswordSignerChange(string Source, string? CertificateSha256);

    internal static void MapPasswordNetworkSigner(WebApplication app, ConfigurationStore product,
        PasswordNetworkGrantSigner signer, Func<string> actor)
    {
        const string route = "/api/v1/policy-authoring/password-network-signer/{organization}";
        bool Known(string organization) => Id(organization) && product.Read().Organizations.Any(row => row.Id == organization);

        IResult Status(PasswordNetworkGrantSigner.Settings settings)
        {
            PasswordNetworkGrantSigner.Anchor? anchor = null;
            if (settings.Source != "disabled")
                try { anchor = signer.ReadAnchor(settings, DateTimeOffset.UtcNow); }
                catch (Exception error) when (ProtectionStorageFailure(error) || error is CryptographicException or MachineAuthorizationDeniedException) { }
            return Results.Ok(new
            {
                settings.Revision, settings.OrganizationId, settings.Source, settings.CertificateSha256,
                nativeConfigured = signer.NativeConfigured, nativeAvailable = signer.NativeAvailable(settings.OrganizationId),
                signerAvailable = anchor is not null, publicKeySha256 = anchor?.PublicKeySha256
            });
        }

        app.MapGet(route, (string organization, HttpContext context) =>
        {
            _ = Session(context, actor());
            try { return Known(organization) ? Status(signer.Read(organization)) : Results.NotFound(); }
            catch (Exception error) when (ProtectionStorageFailure(error) || error is JsonException)
            { return Results.Conflict(new { error = "password_grant_signer_configuration_unavailable" }); }
        });

        app.MapPut(route, async (string organization, HttpContext context) =>
        {
            string who = actor();
            _ = Session(context, who);
            if (!ulong.TryParse(context.Request.Headers.IfMatch.ToString(), out ulong revision))
                return Results.BadRequest(new { error = "expected_revision_required" });
            string reason = CommercialAuditReason.Read(context);
            try
            {
                if (!Known(organization)) return Results.NotFound();
                var change = await Read<PasswordSignerChange>(context);
                var updated = signer.Configure(organization, revision, change.Source, change.CertificateSha256,
                    who, reason);
                return Status(updated);
            }
            catch (InvalidOperationException error) when (error.Message == "password_grant_signer_revision_conflict")
            { return Results.Conflict(new { error = error.Message }); }
            catch (Exception error) when (ProtectionStorageFailure(error) || error is CryptographicException or
                MachineAuthorizationDeniedException or JsonException or InvalidOperationException)
            { return Results.Conflict(new { error = "password_grant_signer_configuration_refused" }); }
        });
    }
}
