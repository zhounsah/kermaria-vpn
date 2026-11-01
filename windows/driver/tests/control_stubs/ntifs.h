#ifndef KVP_STUB_NTIFS_H
#define KVP_STUB_NTIFS_H
#include <stdint.h>
#include <stddef.h>
#ifndef TEST_NDIS_H
typedef uint32_t ULONG; typedef int NTSTATUS;
typedef unsigned char BOOLEAN;
typedef void *PETHREAD;
typedef struct { int RequestorMode; struct { struct { PETHREAD Thread; } Overlay; } Tail; } IRP, *PIRP;
#endif
typedef uint32_t ACCESS_MASK; typedef void *PSID; typedef void *PACL;
typedef struct { unsigned char Value[6]; } SID_IDENTIFIER_AUTHORITY;
typedef struct { int unused; } SECURITY_DESCRIPTOR;
typedef struct { int authorized; } SECURITY_SUBJECT_CONTEXT, *PSECURITY_SUBJECT_CONTEXT;
typedef void *PEPROCESS;
typedef struct { ACCESS_MASK GenericRead, GenericWrite, GenericExecute, GenericAll; } GENERIC_MAPPING;
#define SECURITY_NT_AUTHORITY {{0,0,0,0,0,5}}
#define FILE_GENERIC_READ 0x100
#define FILE_GENERIC_WRITE 0x200
#define FILE_GENERIC_EXECUTE 0x400
#define FILE_ALL_ACCESS 0x800
#define FILE_READ_DATA 1
#define STATUS_ACCESS_DENIED (-1)
#define PASSIVE_LEVEL 0
#define ACL_REVISION 2
#define SECURITY_DESCRIPTOR_REVISION 1
#define NT_SUCCESS(x) ((x)>=0)
#define TRUE 1
#define FALSE 0
#define UserMode 1
#define KernelMode 0
int KeGetCurrentIrql(void);
NTSTATUS RtlInitializeSid(PSID,SID_IDENTIFIER_AUTHORITY *,unsigned char);
ULONG *RtlSubAuthoritySid(PSID,ULONG);
NTSTATUS RtlCreateAcl(PACL,ULONG,ULONG);
NTSTATUS RtlAddAccessAllowedAce(PACL,ULONG,ACCESS_MASK,PSID);
NTSTATUS RtlCreateSecurityDescriptor(SECURITY_DESCRIPTOR *,ULONG);
NTSTATUS RtlSetOwnerSecurityDescriptor(SECURITY_DESCRIPTOR *,PSID,BOOLEAN);
NTSTATUS RtlSetGroupSecurityDescriptor(SECURITY_DESCRIPTOR *,PSID,BOOLEAN);
NTSTATUS RtlSetDaclSecurityDescriptor(SECURITY_DESCRIPTOR *,BOOLEAN,PACL,BOOLEAN);
BOOLEAN SeAccessCheck(SECURITY_DESCRIPTOR *,PSECURITY_SUBJECT_CONTEXT,BOOLEAN,ACCESS_MASK,ACCESS_MASK,void *,GENERIC_MAPPING *,int,ACCESS_MASK *,NTSTATUS *);
void SeLockSubjectContext(PSECURITY_SUBJECT_CONTEXT);
void SeUnlockSubjectContext(PSECURITY_SUBJECT_CONTEXT);
void SeCaptureSubjectContext(PSECURITY_SUBJECT_CONTEXT);
void SeReleaseSubjectContext(PSECURITY_SUBJECT_CONTEXT);
PEPROCESS IoGetRequestorProcess(PIRP);
PEPROCESS PsGetCurrentProcess(void);
PETHREAD PsGetCurrentThread(void);
#endif

