# Isolated MS-CHAPv2 authenticator

`MsChapV2` handles CHAP packets without the PPP protocol field or HDLC framing. It does not implement a PPP state machine, L2TP, IPsec, network I/O, lease management or admission. It is not wired to RRAS or any listener.

The broker must provide an independently generated, high-entropy, temporary per-lease password and the exact expected CHAP name as printable ASCII bytes (1–256 bytes, no spaces). Passwords are 1–256 UTF-16 code units, passed as caller-owned characters. The caller must clear its own secret buffers and keep the secret out of logs. For the RFC challenge hash, a `DOMAIN\` prefix is removed only after the entire received name matches the expected identity byte for byte. No case folding or domain aliases are applied.

Call `CreateChallenge` once per attempt; retain its 16-byte challenge and identifier in the protected lease context and send the returned CHAP packet. Pass that exact pair, expected name, credential and one complete response packet to `TryVerify`. A `true` result returns a complete CHAP Success packet containing `S=` and the RFC authenticator response; `false` returns no packet or proof. Invalid local inputs and unavailable CNG algorithms throw. There is no downgrade or managed MD4 fallback.

The owner of the state machine must enforce short expiry, one-time challenge consumption, rejection of duplicate responses, attempt/rate limits, cancellation on lease revocation, and transport/channel protection. These cannot be inferred from a stateless verifier. Zero temporary secrets and remove lease state when finished. A successful response alone does not establish a VPN session or authorize network access. MS-CHAPv2 is a legacy protocol; use it only within the authenticated, confidential channel and temporary credential model specified by the broker.

The parser bounds packet size and requires the exact length, response value size, identifier, zero reserved bytes and flags, and exact name. MD4 and DES use Windows BCrypt, SHA-1 uses the OS-backed .NET implementation, and the 24-byte NT response is compared in constant time. The component clears its own password-derived byte buffers and native crypto handles; it cannot erase copies retained by the caller, runtime, operating system or a crash dump.

Test vector: [RFC 2759 section 9](https://www.rfc-editor.org/rfc/rfc2759#section-9). The example uses a low-entropy password solely as a public interoperability fixture, never as an operational credential.
