/* LAB_ONLY: pthread registry and fake time. No KVA1 dispatch, real FILE_OBJECT,
 * NDIS or Halt. The independent owner is a test token, not a RX worker. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
typedef struct {
 KVP_INSTANCE_REGISTRY_LAB reg; KVP_INSTANCE_ENTRY_LAB entry;
 KVP_FILE_BINDING_LAB file,other; KVP_SESSION_STATE_LAB session;
 int adapter,owner; atomic_int go; NDIS_STATUS transfer,publish; ULONG64 claim_generation;
} FIX;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
static void setup(FIX *f) {
 UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3}; ULONG64 deadline;
 memset(f,0,sizeof(*f));
 assert(KvpInstanceRegistryInitialize(&f->reg,10)==NDIS_STATUS_SUCCESS);
 KvpInstanceEntryInitialize(&f->entry);
 assert(KvpInstancePublishWithIdentity(&f->reg,&f->entry,42,&f->adapter,id,mac)==NDIS_STATUS_SUCCESS);
 assert(KvpDataCandidateResumeByInstance(&f->entry)==NDIS_STATUS_SUCCESS);
 KvpFileBindingInitialize(&f->file,&f->reg); KvpFileBindingInitialize(&f->other,&f->reg);
 assert(KvpFileBindingBind(&f->file,42,f->entry.generation)==NDIS_STATUS_SUCCESS);
 assert(KvpSessionStateInitialize(&f->session,&f->file)==NDIS_STATUS_SUCCESS);
 assert(KvpSessionStateActivate(&f->session,id,mac,42,f->entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
}
static void *transfer_thread(void *p) { FIX *f=p; while(!atomic_load(&f->go)) {} f->transfer=KvpFileBindingTransferActiveCandidate(&f->file,&f->session,&f->owner,&f->claim_generation); return NULL; }
static void *publish_thread(void *p) { FIX *f=p; while(!atomic_load(&f->go)) {} f->publish=KvpDataCandidatePublish(&f->session); return NULL; }
static void *revoke_thread(void *p) { FIX *f=p; while(!atomic_load(&f->go)) {} f->publish=KvpSessionStateRevoke(&f->session); return NULL; }
static void *stop_thread(void *p) { FIX *f=p; while(!atomic_load(&f->go)) {} f->publish=KvpFileBindingStop(&f->file); return NULL; }
int main(void) {
 FIX f; int i; pthread_t a,b; KVP_INSTANCE_ENTRY_LAB *pin; KVP_SESSION_RESERVATION_LAB reservation;
 for(i=0;i<32;++i) {
  setup(&f);
  assert(pthread_create(&a,NULL,transfer_thread,&f)==0 && pthread_create(&b,NULL,publish_thread,&f)==0);
  atomic_store(&f.go,1);
  assert(pthread_join(a,NULL)==0 && pthread_join(b,NULL)==0);
  assert(f.publish==NDIS_STATUS_SUCCESS);
  if(f.transfer==NDIS_STATUS_NOT_ACCEPTED) {
   /* Publication may win; transfer deliberately requires it unpublished. */
   KvpDataCandidateUnpublish(&f.session);
   assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&f.claim_generation)==NDIS_STATUS_SUCCESS);
   assert(KvpDataCandidatePublish(&f.session)==NDIS_STATUS_SUCCESS);
  } else assert(f.transfer==NDIS_STATUS_SUCCESS);
  assert(f.claim_generation!=0);
  assert(f.entry.claimant==&f.owner && f.entry.candidate_owner==&f.session && f.entry.candidate_session==&f.session);
  pin=KvpFileBindingAcquire(&f.file); assert(pin==&f.entry); KvpFileBindingRelease(&f.file,pin);
  assert(KvpDataCandidateTxAcquire(&f.entry,&reservation)); KvpDataCandidateTxRelease(&reservation);
  assert(KvpFileBindingBind(&f.other,42,f.entry.generation)==NDIS_STATUS_NOT_ACCEPTED);
  assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
  assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
  assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
  assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
  KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
  KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.owner);
  assert(KvpInstanceClaim(&f.reg,42,f.entry.generation,&f.adapter)==NDIS_STATUS_SUCCESS);
  KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.adapter);
  assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&f.reg);
  assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 }
 for(i=0;i<32;++i) {
  setup(&f);
  assert(pthread_create(&a,NULL,transfer_thread,&f)==0 && pthread_create(&b,NULL,stop_thread,&f)==0);
  atomic_store(&f.go,1); assert(pthread_join(a,NULL)==0 && pthread_join(b,NULL)==0);
  assert(f.publish==NDIS_STATUS_SUCCESS);
  assert(f.transfer==NDIS_STATUS_SUCCESS || f.transfer==NDIS_STATUS_NOT_ACCEPTED);
  assert(KvpFileBindingBind(&f.other,42,f.entry.generation)==NDIS_STATUS_NOT_ACCEPTED);
  assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
  assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
  if(f.transfer==NDIS_STATUS_SUCCESS) {
   assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
   KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.owner);
  } else assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_SUCCESS);
  KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
  assert(KvpInstanceClaim(&f.reg,42,f.entry.generation,&f.adapter)==NDIS_STATUS_SUCCESS);
  KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.adapter);
  assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&f.reg);
  assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 }
 for(i=0;i<32;++i) {
  setup(&f);
  assert(pthread_create(&a,NULL,transfer_thread,&f)==0 && pthread_create(&b,NULL,revoke_thread,&f)==0);
  atomic_store(&f.go,1); assert(pthread_join(a,NULL)==0 && pthread_join(b,NULL)==0);
  assert(f.publish==NDIS_STATUS_SUCCESS);
  assert(f.transfer==NDIS_STATUS_SUCCESS || f.transfer==NDIS_STATUS_NOT_ACCEPTED);
  assert(KvpFileBindingBind(&f.other,42,f.entry.generation)==NDIS_STATUS_NOT_ACCEPTED);
  assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
  assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
  if(f.transfer==NDIS_STATUS_SUCCESS) {
   assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
   KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.owner);
  } else assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_SUCCESS);
  KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
  assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&f.reg);
  assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 }
 /* Simulated premature external release followed by same-address claim:
  * an old binding must not acquire or publish against a new incarnation. */
 setup(&f);
 assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&f.claim_generation)==NDIS_STATUS_SUCCESS);
 KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.owner);
 assert(KvpInstanceClaim(&f.reg,42,f.entry.generation,&f.owner)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingAcquire(&f.file)==NULL);
 assert(KvpDataCandidatePublish(&f.session)==NDIS_STATUS_NOT_ACCEPTED);
 assert(!KvpDataCandidateTxAcquire(&f.entry,&reservation));
 assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_NOT_ACCEPTED);
 KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
 KvpInstanceReleaseClaim(&f.reg,42,f.entry.generation,&f.owner);
 assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&f.reg);
 assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 setup(&f);
 assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&f.claim_generation)==NDIS_STATUS_NOT_ACCEPTED);
 assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_SUCCESS);
 KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
 assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&f.reg);
 assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 setup(&f);
 assert(KvpInstanceWithdrawAndDrain(&f.reg,&f.entry)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingTransferActiveCandidate(&f.file,&f.session,&f.owner,&f.claim_generation)==NDIS_STATUS_NOT_ACCEPTED);
 assert(KvpDataCandidatePublish(&f.session)==NDIS_STATUS_NOT_ACCEPTED);
 assert(KvpSessionStateRevoke(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpSessionStateDrainControlOnly(&f.session)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingStop(&f.file)==NDIS_STATUS_SUCCESS);
 assert(KvpFileBindingReleaseClaim(&f.file)==NDIS_STATUS_SUCCESS);
 KvpSessionStateDestroy(&f.session); KvpFileBindingDestroy(&f.file); KvpFileBindingDestroy(&f.other);
 KvpInstanceRegistryDestroy(&f.reg);
 assert(pthread_cond_destroy(&f.entry.users.zero)==0); assert(pthread_mutex_destroy(&f.entry.users.lock)==0);
 puts("LAB_ONLY: courses transfert/publication et stop, retrait PnP simule et claim conservee"); return 0;
}
