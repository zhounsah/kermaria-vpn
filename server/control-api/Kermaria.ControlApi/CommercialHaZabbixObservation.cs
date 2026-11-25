internal sealed record CommercialHaZabbixObservation(string ApiUrl, string CertificateSha256, string TriggerId,
    int PollIntervalMs = 5000, int TimeoutMs = 1500, int MaxAgeMs = 20000)
{
    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(ApiUrl) || ApiUrl.Length > 2048 || ApiUrl != ApiUrl.Trim() ||
            ApiUrl.Any(char.IsControl) || ApiUrl.Contains('\\') ||
            !Uri.TryCreate(ApiUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            string.IsNullOrEmpty(uri.Host) || uri.UserInfo.Length != 0 || ApiUrl.Contains('?') || ApiUrl.Contains('#') ||
            CertificateSha256 is null || CertificateSha256.Length != 64 || !CertificateSha256.All(Uri.IsHexDigit) ||
            string.IsNullOrEmpty(TriggerId) || TriggerId.Length > 20 || TriggerId[0] == '0' ||
            !TriggerId.All(char.IsAsciiDigit) || !ulong.TryParse(TriggerId, out _) ||
            PollIntervalMs is < 250 or > 60000 || TimeoutMs is < 100 or > 30000 ||
            TimeoutMs > PollIntervalMs || MaxAgeMs > 300000 || MaxAgeMs < PollIntervalMs + TimeoutMs)
            throw new InvalidDataException("Invalid Zabbix observation settings");
    }
}
