package vn.mba.cipher.service;

import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import java.util.*;

public final class CryptoContext {
    public final String algorithm, op;
    public final CryptoRequest request;
    public String text;
    public final List<Map<String,String>> steps = new ArrayList<>();
    public final Map<String,Object> details = new LinkedHashMap<>();
    public final List<String> warnings = new ArrayList<>();
    public CryptoContext(String algorithm, CryptoRequest request) { this.algorithm=algorithm; this.op=request.operation().toUpperCase(Locale.ROOT); this.request=request; this.text=request.input(); }
    public String opt(String key,String fallback) { String value=request.options().get(key); return value==null?fallback:value; }
    public boolean bool(String key,boolean fallback) { String value=opt(key,String.valueOf(fallback)); AbstractCipherService.require(value.equals("true")||value.equals("false"),key,"Tham số "+key+" phải là true hoặc false."); return Boolean.parseBoolean(value); }
    public void step(String label,String input,String output,String calculation) { if(steps.size()<80)steps.add(Map.of("label",label,"input",input,"output",output,"calculation",calculation)); }
    public CryptoResult finish(String result) { if(steps.size()==80)warnings.add("Chỉ hiển thị tối đa 80 bước; toàn bộ dữ liệu vẫn được xử lý."); return new CryptoResult(algorithm,op,result,text,steps,details,warnings); }
}
