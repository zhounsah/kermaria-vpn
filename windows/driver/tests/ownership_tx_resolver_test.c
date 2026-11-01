#include "ndis_data_candidate_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
    KVP_ADAPTER_DATA_VIEW_LAB view, zero;
    KVP_INSTANCE_ENTRY_LAB instance;
    memset(&view,0xa5,sizeof(view)); memset(&zero,0,sizeof(zero)); memset(&instance,0,sizeof(instance));
    assert(!KvpAdapterCandidateResolve(&instance,&view));
    assert(!memcmp(&view,&zero,sizeof(view)));
    assert(!KvpAdapterCandidateResolve(NULL,&view));
    assert(!KvpAdapterCandidateResolve(&instance,NULL));
    puts("LAB_ONLY: candidate adapter resolver remains hard-deny"); return 0;
}
