/* Reference-monitor check on one service SID selected by the build identity.
 * Used by device CREATE and the per-IOCTL issuing-subject checks. */
#include "kvp_service_auth_lab.h"

#if defined(KVP_LAB_MANAGED_TUNNEL_SERVICE) && !defined(KVP_LAB_REALDATA_TRIAL)
#error Managed Tunnel service authorization is restricted to the separate LAB_ONLY data trial.
#endif

BOOLEAN KvpServiceSubjectAllowedLab(PSECURITY_SUBJECT_CONTEXT subject)
{
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    ULONG sid_storage[8] = {0};
    ULONG acl_storage[32] = {0};
    PSID service_sid = (PSID)sid_storage;
    PACL acl = (PACL)acl_storage;
    SECURITY_DESCRIPTOR descriptor;
    GENERIC_MAPPING mapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                                FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
    ACCESS_MASK granted = 0;
    NTSTATUS access_status = STATUS_ACCESS_DENIED;
    BOOLEAN allowed;
    if (subject == NULL || KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    if (!NT_SUCCESS(RtlInitializeSid(service_sid, &authority, 6))) return FALSE;
    *RtlSubAuthoritySid(service_sid, 0) = 80;
#if defined(KVP_PRODUCTION_ADAPTER) && KVP_PRODUCTION_ADAPTER
    /* NT SERVICE\KermariaVpnClientTunnel, from Windows sc.exe showsid. */
    *RtlSubAuthoritySid(service_sid, 1) = 1222207176UL;
    *RtlSubAuthoritySid(service_sid, 2) = 3865268690UL;
    *RtlSubAuthoritySid(service_sid, 3) = 1155039347UL;
    *RtlSubAuthoritySid(service_sid, 4) = 3106317355UL;
    *RtlSubAuthoritySid(service_sid, 5) = 186590243UL;
#elif defined(KVP_LAB_MANAGED_TUNNEL_SERVICE)
    /* Legacy managed LAB only: NT SERVICE\KermariaVpnTunnel. */
    *RtlSubAuthoritySid(service_sid, 1) = 1107441238UL;
    *RtlSubAuthoritySid(service_sid, 2) = 1123046810UL;
    *RtlSubAuthoritySid(service_sid, 3) = 916690085UL;
    *RtlSubAuthoritySid(service_sid, 4) = 3504379696UL;
    *RtlSubAuthoritySid(service_sid, 5) = 1910670467UL;
#else
    *RtlSubAuthoritySid(service_sid, 1) = 2852719337UL;
    *RtlSubAuthoritySid(service_sid, 2) = 3089459185UL;
    *RtlSubAuthoritySid(service_sid, 3) = 2470710628UL;
    *RtlSubAuthoritySid(service_sid, 4) = 3527147677UL;
    *RtlSubAuthoritySid(service_sid, 5) = 3026622714UL;
#endif
    if (!NT_SUCCESS(RtlCreateAcl(acl, sizeof(acl_storage), ACL_REVISION)) ||
        !NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_READ_DATA, service_sid)) ||
        !NT_SUCCESS(RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION)) ||
        !NT_SUCCESS(RtlSetOwnerSecurityDescriptor(&descriptor, service_sid, FALSE)) ||
        !NT_SUCCESS(RtlSetGroupSecurityDescriptor(&descriptor, service_sid, FALSE)) ||
        !NT_SUCCESS(RtlSetDaclSecurityDescriptor(&descriptor, TRUE, acl, FALSE))) return FALSE;
    /* The context must have been captured by the OS and must remain alive.
     * Lock it here so SubjectContextLocked is never an unchecked assertion
     * made by a caller. UserMode prevents a kernel-mode bypass of the ACL. */
    SeLockSubjectContext(subject);
    allowed = SeAccessCheck(&descriptor, subject, TRUE, FILE_READ_DATA, 0, NULL,
                            &mapping, UserMode, &granted, &access_status);
    SeUnlockSubjectContext(subject);
    return (BOOLEAN)(allowed && NT_SUCCESS(access_status) && (granted & FILE_READ_DATA) != 0);
}

BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    SECURITY_SUBJECT_CONTEXT subject;
    PEPROCESS requestor;
    BOOLEAN allowed;
    if (irp == NULL || irp->RequestorMode != UserMode ||
        KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    /* The I/O manager records the issuing thread for a user IRP. A process
     * match alone cannot detect another impersonating thread in that process.
     * Refuse a dispatch after a thread-context switch. */
    if (irp->Tail.Overlay.Thread == NULL ||
        irp->Tail.Overlay.Thread != PsGetCurrentThread()) return FALSE;
    requestor = IoGetRequestorProcess(irp);
    if (requestor == NULL || requestor != PsGetCurrentProcess()) return FALSE;
    SeCaptureSubjectContext(&subject);
    allowed = KvpServiceSubjectAllowedLab(&subject);
    SeReleaseSubjectContext(&subject);
    return allowed;
}
