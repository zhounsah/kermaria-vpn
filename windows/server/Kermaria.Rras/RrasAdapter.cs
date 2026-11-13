using System.Net;
using System.Net.Sockets;

namespace Kermaria.Rras;

public enum RrasProtocol { Ikev2, Sstp }
public enum SessionState { Unknown, Inactive, Active }
public enum DecisionReason { Candidate, Unavailable, InvalidInput, Stale, ScopeMismatch, PolicyInvalid, Revoked, RouteOrAclDenied }
public sealed record RrasObservation(RrasProtocol Protocol, string SessionId, string Principal, SessionState State, DateTimeOffset ObservedAt);
public sealed record RrasBinding(RrasProtocol Protocol, string SessionId, string Principal, string Organization, string PolicyId, string Route, string AclId);

// These are assertions from independent providers, not cryptographic verification by this component.
public sealed record PolicyEvidence(string Organization, string PolicyId, ulong Revision, DateTimeOffset NotBefore, DateTimeOffset ExpiresAt,
    string Principal, string Route, string AclId, bool SignatureVerified, bool IsCurrent, bool RevocationKnownGood, bool RouteGranted, bool AclGranted);
public sealed record Evaluation(DecisionReason Reason, ulong? PolicyRevision = null);
public enum ProvisioningResult { Unavailable }

/// <summary>Consultative only; the caller must independently authenticate evidence and enforce policy.</summary>
public sealed class RrasAdapter(RrasProtocol protocol, IRrasInventory inventory)
{
    public RrasInventory Inventory()
    {
        try { return RrasInventoryValidation.Validate(inventory.Read()); }
        catch (Exception ex) when (ex is not OutOfMemoryException and not StackOverflowException)
        { return new(ServiceObservation.Unavailable, null); }
    }

    public Evaluation Evaluate(RrasObservation? observation, RrasBinding? binding, PolicyEvidence? policy, DateTimeOffset now, TimeSpan maxAge)
    {
        if (observation is null || binding is null || policy is null) return new(DecisionReason.InvalidInput);
        if (!Enum.IsDefined(protocol) || !Enum.IsDefined(observation.Protocol) || !Enum.IsDefined(binding.Protocol) ||
            !Id(observation.SessionId) || !Id(observation.Principal) || !Id(binding.SessionId) || !Id(binding.Principal) ||
            !Id(binding.Organization) || !Id(binding.PolicyId) || !Id(binding.AclId) || !CanonicalPrivatePrefix(binding.Route))
            return new(DecisionReason.InvalidInput);
        if (maxAge <= TimeSpan.Zero || maxAge > TimeSpan.FromSeconds(300) || observation.ObservedAt > now || now - observation.ObservedAt > maxAge)
            return new(DecisionReason.Stale);
        if (Inventory().Service != ServiceObservation.Running || observation.State != SessionState.Active)
            return new(DecisionReason.Unavailable);
        if (protocol != observation.Protocol || protocol != binding.Protocol || observation.SessionId != binding.SessionId ||
            observation.Principal != binding.Principal || binding.Principal != policy.Principal || binding.Organization != policy.Organization ||
            binding.PolicyId != policy.PolicyId)
            return new(DecisionReason.ScopeMismatch);
        if (!policy.SignatureVerified || !policy.IsCurrent || policy.Revision == 0 || now < policy.NotBefore || now >= policy.ExpiresAt)
            return new(DecisionReason.PolicyInvalid);
        if (!policy.RevocationKnownGood) return new(DecisionReason.Revoked);
        if (!policy.RouteGranted || !policy.AclGranted || binding.Route != policy.Route || binding.AclId != policy.AclId)
            return new(DecisionReason.RouteOrAclDenied);
        return new(DecisionReason.Candidate, policy.Revision);
    }

    // No privileged mutation or PKI operation is implemented; repeated calls have no effects.
    public ProvisioningResult Provision() => ProvisioningResult.Unavailable;

    private static bool Id(string? value) => value is { Length: > 0 and <= 128 } &&
        value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':');

    private static bool CanonicalPrivatePrefix(string? text)
    {
        if (text is null) return false;
        string[] parts = text.Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
            ip.ToString() != parts[0] || !int.TryParse(parts[1], out int prefix) || prefix is < 8 or > 32 || parts[1] != prefix.ToString()) return false;
        byte[] b = ip.GetAddressBytes();
        uint value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        uint mask = uint.MaxValue << (32 - prefix);
        bool privateRange = (prefix >= 8 && b[0] == 10) || (prefix >= 12 && b[0] == 172 && b[1] is >= 16 and <= 31) ||
                            (prefix >= 16 && b[0] == 192 && b[1] == 168);
        return privateRange && (value & mask) == value;
    }
}
