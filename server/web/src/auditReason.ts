// HTTP header values remain ASCII; the audit text retains its Unicode content.
export function auditHeaders(reason:string):Record<string,string>{
 return {"X-Change-Reason":encodeURIComponent(reason),"X-Change-Reason-Encoding":"uri-component"};
}
