#ifndef KVP_NDIS_H
#define KVP_NDIS_H

/* Prevent the old single-macro injection from silently producing a binary
 * named like the standard Scaffold. This is not protection from a party that
 * deliberately forges build properties or edits the project. */
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && \
    (!defined(KVP_LAB_CANDIDATE_ISOLATED) || !KVP_LAB_CANDIDATE_ISOLATED)
#error Candidate data build requires the isolated candidate build property.
#endif

/* WDK ndis.h declares anonymous unions. Keep /W4 /WX for our own code. */
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable: 4201)
#endif
#include <ndis.h>
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

#endif
