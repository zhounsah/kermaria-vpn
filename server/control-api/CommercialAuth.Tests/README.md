# Commercial HTTP authorization regression harness

Run from the official repository with `dotnet run --project server/control-api/CommercialAuth.Tests/CommercialAuth.Tests.csproj --artifacts-path .codex/commercial-auth-tests`.

The harness starts the real commercial host on an ephemeral loopback socket, authenticates with an independent private fixture credential and checks default-deny authentication/origin rules, required audit, revision conflicts, absence of default business objects, and truthful unavailable runtime state. It never contacts an AD server or production service. It does not install or configure a VPN engine. Its fixture and receipt are kept under `.codex/softether-equivalence-20261117/`.

Windows machine-owned storage requires rights that an ordinary user process does not possess. The harness detects that precondition and checks the resulting explicit unavailability rather than weakening the product ACL checks. A successful run proves only these local HTTP component contracts; it is not SRV-25 installation, tunnel, traffic, HA or updater delivery qualification.
