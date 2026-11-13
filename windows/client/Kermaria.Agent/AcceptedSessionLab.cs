namespace Kermaria.Agent;

// Captured from the admitted QUIC transport only after the local kernel ACK.
internal sealed record AcceptedSessionLab(FrameBridgeBinding Binding, ulong PolicyRevision, ulong ExpiresAtUnixSeconds);
