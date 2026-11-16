using System.Text;

internal static class CommercialAuditReason
{
    internal static string Read(HttpContext context)
    {
        string value=context.Request.Headers["X-Change-Reason"].ToString();
        string encoding=context.Request.Headers["X-Change-Reason-Encoding"].ToString();
        if(encoding.Length!=0){
            if(encoding!="uri-component"||value.Length>12288)throw new InvalidDataException("Invalid audit reason encoding");
            using var bytes=new MemoryStream();
            for(int i=0;i<value.Length;i++){
                char c=value[i];
                if(c=='%'){
                    if(i+2>=value.Length||!byte.TryParse(value.AsSpan(i+1,2),System.Globalization.NumberStyles.AllowHexSpecifier,System.Globalization.CultureInfo.InvariantCulture,out byte b))throw new InvalidDataException("Invalid audit reason encoding");
                    bytes.WriteByte(b);i+=2;
                }else{if(c>127)throw new InvalidDataException("Invalid audit reason encoding");bytes.WriteByte((byte)c);}
            }
            try{value=new UTF8Encoding(false,true).GetString(bytes.ToArray());}
            catch(DecoderFallbackException){throw new InvalidDataException("Invalid audit reason encoding");}
        }
        if(string.IsNullOrWhiteSpace(value)||value.Length>1024||value.Any(char.IsControl))throw new InvalidDataException("Explicit audit reason required");
        return value;
    }
}
