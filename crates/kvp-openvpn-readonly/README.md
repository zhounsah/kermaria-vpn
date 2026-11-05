# Sprint 12.5: OpenVPN status adapter, LAB_ONLY

This standalone component parses OpenVPN Community --status-version 3 output.
No OpenVPN source code, encryption, network I/O or server management is included.

A reported client ID and byte counters are **not proof of identity**, client
certificate validity, authorization, a working route, or a Connected session.
A management-interface endpoint is privileged: if later wired, it must be
local only with credentials, restricted ACL and verified process identity.
Never expose the OpenVPN management channel on WAN or a public LAN.

The OPENVPN gateway introduced in the Sprint 12.5 contract is restricted to
L3/TUN routing. TAP/L2 requires separate authorization and protocol design.
OpenVPN interop, identity/certificate binding, revocation and actual routing
are NOT implemented here.

Official references:
https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/
https://openvpn.net/community-docs/management-interface/