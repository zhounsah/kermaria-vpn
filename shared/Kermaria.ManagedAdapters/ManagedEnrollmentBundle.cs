namespace Kermaria.ManagedAdapters;

// Public bootstrap material only. A local administrator imports it; a machine
// private key and an authenticated, approved WSS enrollment remain mandatory.
public sealed record ManagedEnrollmentBundle(string Schema, string Mode, MachineScope Scope, string Endpoint,
    string ServerCertificateSha256, string ClientCertificateSha256, DateTimeOffset ExpiresAt)
{
    public void Validate(DateTimeOffset now)
    {
        static bool Id(string? value) => value is { Length: > 0 and <= 64 } &&
            value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
        static bool Hash(string? value) => value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
        if (Schema != "kermaria-managed-enrollment-v1" || Mode != "LAB_ONLY" || Scope is null ||
            !Id(Scope.OrganizationId) || !Id(Scope.MachineId) || Scope.EnrollmentId == Guid.Empty ||
            !Hash(ServerCertificateSha256) || !Hash(ClientCertificateSha256) ||
            ExpiresAt <= now || ExpiresAt > now.AddDays(8) ||
            !Uri.TryCreate(Endpoint, UriKind.Absolute, out var endpoint) || endpoint.Scheme != "wss" ||
            endpoint.AbsolutePath != ManagementChannel.Path || endpoint.UserInfo.Length != 0 ||
            endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0)
            throw new InvalidDataException("Fichier d’enrôlement administré invalide ou expiré.");
    }
}
