#ifndef KVP_SERVICE_AUTH_LAB_H
#define KVP_SERVICE_AUTH_LAB_H
#include <ntifs.h>
/* LAB_ONLY. Caller supplies a captured/locked context belonging to the CREATE
 * requester, at PASSIVE_LEVEL. FALSE on every error. Not called by dispatch. */
BOOLEAN KvpServiceSubjectAllowedLab(PSECURITY_SUBJECT_CONTEXT subject);
#endif
