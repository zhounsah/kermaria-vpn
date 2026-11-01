/* LAB_ONLY: reference-monitor check on a single, explicit service SID.
 * This module is not yet connected to the device's CREATE routine. */
#include "kvp_service_auth_lab.h"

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
    *RtlSubAuthoritySid(service_sid, 1) = 2852719337UL;
    *RtlSubAuthoritySid(service_sid, 2) = 3089459185UL;
    *RtlSubAuthoritySid(service_sid, 3) = 2470710628UL;
    *RtlSubAuthoritySid(service_sid, 4) = 3527147677UL;
    *RtlSubAuthoritySid(service_sid, 5) = 3026622714UL;
    if (!NT_SUCCESS(RtlCreateAcl(acl, sizeof(acl_storage), ACL_REVISION)) ||
        !NT_SUCCESS(RtlAddAccessAllowedAce(acl, ACL_REVISION, FILE_READ_DATA, service_sid)) ||
        !NT_SUCCESS(RtlCreateSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION)) ||
        !NT_SUCCESS(RtlSetOwnerSecurityDescriptor(&descriptor, service_sid, FALSE)) ||
        !NT_SUCCESS(RtlSetGroupSecurityDescriptor(&descriptor, service_sid, FALSE)) ||
        !NT_SUCCESS(RtlSetDaclSecurityDescriptor(&descriptor, TRUE, acl, FALSE))) return FALSE;
    /* The caller must lock the captured subject. Force UserMode checks even
     * if a caller accidentally supplies a more privileged request mode. */
    allowed = SeAccessCheck(&descriptor, subject, TRUE, FILE_READ_DATA, 0, NULL,
                            &mapping, UserMode, &granted, &access_status);
    return (BOOLEAN)(allowed && NT_SUCCESS(access_status) && (granted & FILE_READ_DATA) != 0);
}
