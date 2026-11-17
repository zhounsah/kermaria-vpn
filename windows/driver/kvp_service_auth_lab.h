#ifndef KVP_SERVICE_AUTH_LAB_H
#define KVP_SERVICE_AUTH_LAB_H
#include <ntifs.h>
/* Caller supplies an OS-captured, unlocked subject context at
 * PASSIVE_LEVEL and keeps it alive for the call. This function locks and
 * unlocks the context itself. It does not establish its provenance or prove
 * that a later request comes from the same principal. Called by the IRP
 * authorization helper used by CREATE and the per-IOCTL dispatch checks. */
BOOLEAN KvpServiceSubjectAllowedLab(PSECURITY_SUBJECT_CONTEXT subject);
/* For a direct top-level user IRP only. Checks that the current thread and
 * process are the IRP origin before capturing the thread's subject. This helper
 * does not bind a FILE_OBJECT or authorize any IOCTL by itself. */
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp);
#endif
