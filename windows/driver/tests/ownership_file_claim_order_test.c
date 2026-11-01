#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <stdio.h>
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB instance;
    KVP_FILE_BINDING_LAB old_file, denied_file, new_file;
    int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublish(&registry,&instance,42,&adapter)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&old_file,&registry);
    KvpFileBindingInitialize(&denied_file,&registry);
    assert(KvpFileBindingBind(&old_file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingStop(&old_file)==NDIS_STATUS_SUCCESS);
    /* The former owner's session may now be drained: no replacement claim is
     * possible until the owner explicitly releases it after that drainage. */
    assert(KvpFileBindingBind(&denied_file,42,instance.generation)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingReleaseClaim(&old_file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&new_file,&registry);
    assert(KvpFileBindingBind(&new_file,42,instance.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&denied_file)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&new_file)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&old_file); KvpFileBindingDestroy(&denied_file); KvpFileBindingDestroy(&new_file);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: stopped file retains exclusive claim until explicit release"); return 0;
}
