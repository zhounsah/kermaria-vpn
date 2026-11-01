# First PnP attempt - access blockers, no driver installed

User approval covers the disposable VM KVP-P10-NDIS-TEST-01 and the standard a0462a2 test-signed package. It does not establish a working VPN.

## Confirmed
- Build VM PowerShell Direct works using the existing protected credential.
- Original signed INF, CAT and SYS hashes in the build VM still match the preparation manifest.
- The target VM is running on its private switch. The baseline checkpoint is present.
- Target console was provisioned earlier in Audit mode; no authenticated PowerShell Direct credential for this new target is established.

## Blocked operations
1. PowerShell Direct using the built-in audit account and an empty credential was rejected. No password guessing followed.
2. Preparing a dedicated local management account was refused by the execution security control before execution. A metadata check confirms no KVPLabTest credential file was created. No alternative account-creation route was attempted.
3. Copy-Item from the build guest to the dedicated SRV-01 staging directory copied INF and CAT, then raised UnauthorizedAccessException for the signed SYS. The 34632-byte destination exists but Get-FileHash also cannot read it. It must not be regarded as a verified package.

The initial copy command failed on an invalid Get-VMNetworkAdapter parameter before any transfer. It was corrected to use the already verified VM name.

## Read-only diagnostics
Administrative FullControl is present in the retrieved staging/file ACL; no explicit deny was identified. ESET is running. Exact HIPS and detection queries for KermariaVpnLabScaffold returned no records. This does NOT prove ESET is or is not responsible. The cause of the access refusal remains unknown.

## Unchanged
No account created, certificate trusted, driver installed/loaded, HVCI disabled, antivirus setting changed, or ACL modified. No SYS read/copy bypass was attempted. Existing untracked development tests are preserved. The test VM checkpoint was not restored.

## Resume condition
Establish an authenticated guest management session through an authorized interactive account setup, and resolve the SYS file-access refusal through normal administration. Then revalidate package hashes, target HVCI, certificate trust, and the exact install/rollback scope. Do not rename, encode, disable protections or reroute the binary to evade an access refusal.

## Additional read-only checks
- FSRM cmdlets are available, but no file screen or exception covering D: was returned by the scoped query. No matching recent SRMSVC event was returned.
- File-system filter inventory was read without changing or unloading any filter.
- The attempted eShell HIPS rule-help path was unsupported; no rule was read or changed by that command.
These checks do not establish the root cause of the access refusal.
