#ifndef KVP_SERVICE_AUTH_LAB_H
#define KVP_SERVICE_AUTH_LAB_H
#include <ntifs.h>
/* LAB_ONLY. Caller supplies an OS-captured, unlocked subject context at
 * PASSIVE_LEVEL and keeps it alive for the call. This function locks and
 * unlocks the context itself. It does not establish its provenance or prove
 * that a later request comes from the same principal. Not called by dispatch. */
BOOLEAN KvpServiceSubjectAllowedLab(PSECURITY_SUBJECT_CONTEXT subject);
#endif
