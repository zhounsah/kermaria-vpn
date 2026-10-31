#ifndef KVP_NDIS_H
#define KVP_NDIS_H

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
