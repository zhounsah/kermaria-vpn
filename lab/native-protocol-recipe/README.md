# Native protocol adapter — isolated recipe only

This is a root-executed control adapter, not an admission broker. It supports only `protocols` and `set-protocols`. It never edits host routes, firewalls, interfaces, RRAS, or the system strongSwan service. A successful status means that the dedicated recipe processes, VICI connections and UDP listeners were observed; it does **not** prove a Windows tunnel, firewall isolation, or production admission.

## Fresh offline provisioning

`provision-a-recipe.sh install SCOPE.json PPP.deb XL2TPD.deb` is a **local root** operation to be executed on the explicitly authorized Ubuntu lab machine, never by the SSH adapter. Supply the exact scope JSON described below and Ubuntu-compatible, independently verified package files. The script checks package names and architecture, not authenticity. It refuses an existing recipe directory, unit or namespace, extracts packages without installing them globally, creates two server/client veth pairs in four dedicated namespaces, and writes six disabled units. Both pairs have their own disconnected benchmark network and no default route. A private mount namespace gives each daemon its own `/run`; xl2tpd also gets package overlays for `/usr/sbin`, `/usr/lib` and `/etc`. The server units use the exact adapter names. PSKs and PPP secrets are generated locally and stored in root-only files, never printed. The client units are not controlled by the adapter and can be started separately for the isolated recipe.

The adapter executable and SSH enrollment remain separate: install the adapter through the authorized packaging process. The provisioning script does not start a daemon, verify AppArmor authorization, negotiate IPsec or connect clients. Before use, verify the generated units, veth peers, routes, nft rules, private mounts, package dependencies and AppArmor enforcement locally; run the native IKEv2 and L2TP/PPP tests including plaintext rejection. The sample addresses are isolated benchmark fixtures and do not attach SRV24 or SRV25; connecting final clients requires a separately authorized and proven isolated topology.

`provision-a-recipe.sh teardown` checks the recorded namespace inodes and unit hashes, stops the six named units, refuses live namespace processes or changed veth pairs, then removes only the four recorded namespaces. It retains configuration, secrets, unit definitions, extracted packages and the ledger for review; it does not permit fresh reinstallation over those retained artifacts. Partial installation requires manual inspection and recovery: the script does not guess which resources are safe to delete.

## Transport contract

Install the script as `/usr/local/sbin/kermaria-native-protocols-v1`, owned by root, mode 0755. The forced SSH command is exactly `/usr/local/sbin/kermaria-native-protocols-v1`, with **no arguments**; expose that exact name in the restricted account's PATH only if the transport invokes the bare name. The SSH account must be authorized to execute only this root command, with no arguments or environment overrides; `authorized_keys` alone does not grant root privileges. Disable forwarding and PTY for the key. The caller sends one UTF-8 JSON object of at most 32768 bytes and closes stdin; a trailing newline is optional. Output is exactly one JSON line. No shell commands, paths or credentials are accepted from the request. The transport must treat failures, timeout, malformed output or unknown state as unavailable, never as disabled. A complete transition can exceed the current Web API's 15-second deadline; coordinate that timeout before integration, and always read the state again after a timeout.

Examples (replace the UUIDs; the empty lease UUID is required):

```json
{"operation":"protocols","requestId":"11111111-1111-4111-8111-111111111111","leaseId":"00000000-0000-0000-0000-000000000000"}
```

```json
{"operation":"set-protocols","requestId":"22222222-2222-4222-8222-222222222222","leaseId":"00000000-0000-0000-0000-000000000000","expectedProtocolRevision":1,"enabledProtocols":["ikev2","l2tp_ipsec"]}
```

Success: `{"success":true,"state":"ready","protocolSelection":{"revision":2,"provisioned":["ikev2","l2tp_ipsec"],"enabled":["ikev2","l2tp_ipsec"],"canChange":true,"serverMachineId":"...","organization":"...","hub":"..."}}`. A stale revision returns `success:false`, `state:native-protocols-changed`. Other failures also return `success:false`; they are not authoritative status. Read back after every accepted change. `provisioned` is exactly these two protocols; the C# caller's expected provisioned set must match.

## Protected configuration and state

Create `/etc/kermaria-native-recipe` and `/var/lib/kermaria-native-recipe` as root:root 0700; each parent must be root-owned and not group/world writable and none may be a symlink. Install `/etc/kermaria-native-recipe/config.json` as root:root 0600, with exactly these keys:

```json
{"schema":"kermaria-native-protocol-recipe-v1","mode":"LAB_ONLY","serverMachineId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","organization":"replace_me","hub":"replace_me","notBefore":"2026-01-01T00:00:00Z","expiresAt":"2026-01-02T00:00:00Z"}
```

Use the actual server identity and a current bounded UTC interval; values above are placeholders and intentionally expired. IDs are 1–64 ASCII letters, digits, `_` or `-`; UUID is nonzero canonical lowercase. Scope is also persisted and checked on every operation. After provisioning and independently confirming all three units are stopped and neither namespace contains orphaned charon, xl2tpd or pppd processes, initialize `/var/lib/kermaria-native-recipe/state.json` root:root 0600:

```json
{"revision":1,"enabled":[],"pending":false,"scope":{"serverMachineId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","organization":"replace_me","hub":"replace_me"}}
```

Use the identical identity as in config. Do not reinitialize an existing state file to resolve an error or stale revision.

## Required isolated backend provisioning

Provision these **exact** root-owned units under `/etc/systemd/system/` with no drop-ins, and create the named persistent namespaces before calling the adapter:

| Protocol | Namespace path | Unit(s), in startup order | sole VICI connection |
|---|---|---|---|
| ikev2 | `/run/netns/kermaria-recipe-ikev2` | `kermaria-recipe-ikev2.service` | `recipe-ikev2` |
| l2tp_ipsec | `/run/netns/kermaria-recipe-l2tp` | `kermaria-recipe-l2tp-ipsec.service`, `kermaria-recipe-xl2tpd.service` | `recipe-l2tp` |

These are two independently provisioned endpoints, not two daemons bound to the same namespace and port. Every unit uses the table's `NetworkNamespacePath=`. The generated strongSwan units run `/usr/sbin/charon-systemd` as MainPID with `Type=exec`, a private mount namespace, private `/run` and `unix:///run/charon.vici`. The fixed `ExecStartPost` helper waits for the socket, enters that mount namespace and loads the respective configuration. Each charon must own UDP 500 and 4500. The xl2tpd unit runs the extracted `/usr/sbin/xl2tpd` in foreground as MainPID in the L2TP namespace and must own UDP 1701; its PPP options and secrets are private recipe-only files. The generated profiles are PSK test fixtures, not production credentials. The daemon must load exactly the designated connection, and unit stop must terminate the whole cgroup, including pppd. Do not enable these units at boot.

Before starting any unit, independently verify the complete network topology: namespaces are distinct from the host and each other, have no default IPv4 or IPv6 route, and reach only the specifically authorized isolated lab peers. Audit all veth peers, bridges, forwarding, firewall and routes; in particular enforce IPsec policy for UDP 1701 and deny cleartext L2TP. **The adapter checks namespace identity and absence of default routes, but cannot prove that a veth, bridge, forwarding rule, a more-specific route or a firewall is safe.** Never connect these namespaces to a physical interface, host network, production network or Internet. If the requested final clients cannot reach both isolated endpoints without such a connection, stop and resolve the topology rather than exposing them.

Check AppArmor remains enforcing and permits the dedicated daemon and standard `/run/charon.vici` private mount. Test unit start/stop, VICI load, UDP ownership and namespace identity as root in the isolated environment before enabling Web control. The adapter refuses missing units, drop-ins, wrong MainPID/executable/namespace, missing connections or listeners, orphan processes, default routes, scope mismatch and runtime drift. Root-owned unit files and their referenced scripts/configurations are trusted provisioning inputs; secure and review all of them separately. The script only provisions when explicitly run by the local administrator.

## Rollback and recovery

Changes are serialized. The adapter records `pending:true` durably before changing units, verifies the new runtime and then increments the revision. On failure it attempts to restore the previous selection and verifies it. If rollback cannot be confirmed, or the process is interrupted, the pending marker blocks further calls. Do not delete or reset the state file. An administrator must inspect the exact dedicated units, namespace processes, VICI and firewall; stop only these recipe units in reverse order when appropriate; preserve the state file and logs; reconcile and explicitly repair the ledger with the observed state and a fresh revision before resuming. Expired config also blocks control; teardown remains a manual, targeted systemd stop. Never delete a namespace or peer while it may be in use. A failed stop or unconfirmed rollback is a failure, not a successful disable.

## Local verification

`python -m unittest discover -s lab/native-protocol-recipe -p test_adapter.py -v` runs local doubles only; native Ubuntu provisioning, actual unit behavior, AppArmor, firewall, Web-to-SSH integration and tunnel traffic must be tested separately. No remote operations are performed by the test.
