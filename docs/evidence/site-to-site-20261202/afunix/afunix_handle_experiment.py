import ctypes as c, ctypes.wintypes as w, json, os, subprocess, sys

if len(sys.argv)>1 and sys.argv[1]=='inspect':
    pid=int(sys.argv[2]);handle=int(sys.argv[3]);k=c.WinDLL('kernel32',use_last_error=True);ws=c.WinDLL('ws2_32');n=c.WinDLL('ntdll')
    k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE;k.GetCurrentProcess.restype=w.HANDLE
    k.DuplicateHandle.argtypes=[w.HANDLE,w.HANDLE,w.HANDLE,c.POINTER(w.HANDLE),w.DWORD,w.BOOL,w.DWORD];k.DuplicateHandle.restype=w.BOOL;k.CloseHandle.argtypes=[w.HANDLE]
    ws.WSAStartup.argtypes=[w.WORD,w.LPVOID];ws.getsockname.argtypes=[c.c_size_t,w.LPVOID,c.POINTER(c.c_int)]
    n.NtQueryObject.argtypes=[w.HANDLE,c.c_int,w.LPVOID,w.ULONG,c.POINTER(w.ULONG)];n.NtQueryObject.restype=c.c_long
    class U(c.Structure): _fields_=[('Length',w.USHORT),('MaximumLength',w.USHORT),('Buffer',w.LPWSTR)]
    data=c.create_string_buffer(512);rc=ws.WSAStartup(0x0202,data)
    if rc:print(json.dumps({'error':'WSAStartup','code':rc}));sys.exit(0)
    ph=k.OpenProcess(0x40,False,pid);dup=w.HANDLE()
    if not ph:print(json.dumps({'error':'OpenProcess','code':c.get_last_error()}));sys.exit(0)
    try:
        if not k.DuplicateHandle(ph,w.HANDLE(handle),k.GetCurrentProcess(),c.byref(dup),0,False,2):print(json.dumps({'error':'DuplicateHandle','code':c.get_last_error()}));sys.exit(0)
        nb=c.create_string_buffer(65536);needed=w.ULONG();status=n.NtQueryObject(dup,1,nb,len(nb),c.byref(needed))
        if status!=0:print(json.dumps({'error':'NtQueryObject','code':status & 0xffffffff}));sys.exit(0)
        u=U.from_buffer(nb);name=c.wstring_at(u.Buffer,u.Length//2) if u.Buffer and u.Length else ''
        if name!='\\Device\\Afd':print(json.dumps({'excluded_non_afd':True}));sys.exit(0)
        addr=c.create_string_buffer(256);length=c.c_int(len(addr));rc=ws.getsockname(dup.value,addr,c.byref(length))
        if rc: print(json.dumps({'error':'getsockname','code':ws.WSAGetLastError()}))
        else:
            raw=bytes(addr.raw[:length.value]);family=int.from_bytes(raw[:2],'little');name=raw[2:].split(b'\0',1)[0].decode('utf-8','strict') if family==1 else None
            print(json.dumps({'family':family,'name':name}))
    finally:
        if dup.value:k.CloseHandle(dup)
        k.CloseHandle(ph)
    sys.exit(0)

root=sys.argv[1]
sockpath=os.path.join(root,'probe5.sock')
if os.path.exists(sockpath): raise RuntimeError('SOCKET_COLLISION')
children=[]
try:
    for role in ('bound','other'):
        child=os.path.join(os.path.dirname(__file__),'afunix_fixture_child.ps1')
        p=subprocess.Popen(['pwsh','-NoProfile','-NonInteractive','-File',child,role,sockpath],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        children.append(p)
    rows=[json.loads(p.stdout.readline()) for p in children]
    k=c.WinDLL('kernel32',use_last_error=True); n=c.WinDLL('ntdll'); ws=c.WinDLL('ws2_32',use_last_error=True)
    k.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD];k.OpenProcess.restype=w.HANDLE
    k.DuplicateHandle.argtypes=[w.HANDLE,w.HANDLE,w.HANDLE,c.POINTER(w.HANDLE),w.DWORD,w.BOOL,w.DWORD];k.DuplicateHandle.restype=w.BOOL
    k.GetCurrentProcess.restype=w.HANDLE;k.CloseHandle.argtypes=[w.HANDLE]
    k.GetFinalPathNameByHandleW.argtypes=[w.HANDLE,w.LPWSTR,w.DWORD,w.DWORD];k.GetFinalPathNameByHandleW.restype=w.DWORD
    n.NtQueryObject.argtypes=[w.HANDLE,c.c_int,w.LPVOID,w.ULONG,c.POINTER(w.ULONG)];n.NtQueryObject.restype=c.c_long
    n.NtQuerySystemInformation.argtypes=[c.c_int,w.LPVOID,w.ULONG,c.POINTER(w.ULONG)];n.NtQuerySystemInformation.restype=c.c_long
    ws.getsockname.argtypes=[c.c_size_t,w.LPVOID,c.POINTER(c.c_int)];ws.getsockname.restype=c.c_int
    ws.WSAStartup.argtypes=[w.WORD,w.LPVOID];ws.WSAStartup.restype=c.c_int
    winsock_data=c.create_string_buffer(512);startup=ws.WSAStartup(0x0202,winsock_data)
    if startup!=0:raise OSError('WSAStartup_failed',startup)
    class U(c.Structure): _fields_=[('Length',w.USHORT),('MaximumLength',w.USHORT),('Buffer',w.LPWSTR)]
    class Entry(c.Structure): _fields_=[('Object',c.c_void_p),('ProcessId',c.c_size_t),('HandleValue',c.c_size_t),('Access',w.ULONG),('BackTrace',w.USHORT),('TypeIndex',w.USHORT),('Attributes',w.ULONG),('Reserved',w.ULONG)]
    size=1024*1024; needed=w.ULONG()
    while True:
        data=c.create_string_buffer(size);status=n.NtQuerySystemInformation(64,data,size,c.byref(needed))
        if status==0:break
        if (status & 0xffffffff)!=0xc0000004 or size>=134217728:raise OSError('system_handle_inventory_failed',hex(status & 0xffffffff))
        size=max(size*2,needed.value+65536)
    count=c.c_size_t.from_buffer(data).value;start=2*c.sizeof(c.c_void_p)
    if count>(size-start)//c.sizeof(Entry):raise ValueError('handle_count_invalid')
    entries=(Entry*count).from_buffer(data,start)
    # Discovery uses only the target PID and the expected pathname; the known
    # socket handle supplied by the child is used solely to validate the result.
    for row in rows:
        reference=[e for e in entries if e.ProcessId==row['pid'] and e.HandleValue==row['socket_handle']]
        if len(reference)!=1:raise ValueError('socket_type_reference_not_unique')
        type_index=reference[0].TypeIndex
        candidates=[e.HandleValue for e in entries if e.ProcessId==row['pid'] and e.TypeIndex==type_index]
        found=[];errors={};timeouts=[]
        for handle in candidates:
            try:
                result=subprocess.run([sys.executable,__file__,'inspect',str(row['pid']),str(handle)],capture_output=True,text=True,timeout=1)
                if result.returncode:errors['worker_failure']=errors.get('worker_failure',0)+1;continue
                obj=json.loads(result.stdout)
                if obj.get('name') and os.path.normcase(obj['name'])==os.path.normcase(sockpath):found.append(handle)
                if obj.get('error'):key=obj['error']+':'+str(obj['code']);errors[key]=errors.get(key,0)+1
            except subprocess.TimeoutExpired:timeouts.append(handle)
        row['discovery']={'file_type_candidates':len(candidates),'exact_path_matches':found,'errors':errors,'timed_out_handles':timeouts,
                          'matched_ground_truth':row['socket_handle'] in found}
    for row in rows:
        matches=[e for e in entries if e.ProcessId==row['pid'] and e.HandleValue==row['socket_handle']]
        row['system_inventory_matches']=len(matches)
        if len(matches)==1: row['object_type_index']=matches[0].TypeIndex
        ph=k.OpenProcess(0x40,False,row['pid'])
        if not ph:row['open_process_error']=c.get_last_error();continue
        dup=w.HANDLE()
        try:
            if not k.DuplicateHandle(ph,w.HANDLE(row['socket_handle']),k.GetCurrentProcess(),c.byref(dup),0,False,2):row['duplicate_error']=c.get_last_error();continue
            for label,kind in [('object_name',1),('object_type',2)]:
                buf=c.create_string_buffer(65536);needed2=w.ULONG();st=n.NtQueryObject(dup,kind,buf,len(buf),c.byref(needed2))
                row[label+'_status']='0x%08X'%(st & 0xffffffff)
                if st==0:
                    u=U.from_buffer(buf);row[label]=c.wstring_at(u.Buffer,u.Length//2) if u.Buffer and u.Length else ''
            pathbuf=c.create_unicode_buffer(32768);c.set_last_error(0);used=k.GetFinalPathNameByHandleW(dup,pathbuf,len(pathbuf),0)
            row['final_path']=pathbuf.value if used else None;row['final_path_error']=0 if used else c.get_last_error()
            addr=c.create_string_buffer(256);length=c.c_int(len(addr));rc=ws.getsockname(dup.value,addr,c.byref(length))
            row['getsockname_result']=rc;row['getsockname_error']=0 if rc==0 else ws.WSAGetLastError()
            if rc==0:row['getsockname_raw_hex']=bytes(addr.raw[:length.value]).hex()
        finally:
            if dup.value:k.CloseHandle(dup)
            k.CloseHandle(ph)
    result={'scenario':'two_local_af_unix_processes','socket_path':sockpath,'socket_path_exists':os.path.exists(sockpath),'fixtures':rows,
            'interpretation':'Socket handle values supplied by fixtures as ground truth; no ownership inference from ACL.'}
    print(json.dumps(result,indent=2))
finally:
    for p in children:
        try:p.stdin.write('\n');p.stdin.flush()
        except (BrokenPipeError,ValueError,OSError):pass
    for p in children:
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
