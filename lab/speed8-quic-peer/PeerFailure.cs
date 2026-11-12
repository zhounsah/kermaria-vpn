using System.Security.Authentication;

// Codes are application-defined constants; exception messages from TLS and OS are never logged.
internal sealed class PeerFailure(string code) : AuthenticationException(code)
{
    internal string Code { get; } = code;
}
