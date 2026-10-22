package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.service.AbstractCipherService;
import vn.mba.cipher.service.CryptoContext;
import vn.mba.cipher.service.CaesarService;
import java.math.BigInteger;
import java.util.Locale;

@Service
public class CaesarServiceImpl extends AbstractCipherService implements CaesarService {
    @Override public String algorithm() { return "caesar"; }
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("caesar",request);
        prepare(c,false); boolean decrypt=c.op.equals("DECRYPT"), preserveCase=c.bool("preserveCase",true);
        int shift=big(c,"k","3").mod(BigInteger.valueOf(26)).intValue(); StringBuilder out=new StringBuilder();
        for(char ch:c.text.toCharArray()){
            if(!Character.isLetter(ch)||Character.toUpperCase(ch)<'A'||Character.toUpperCase(ch)>'Z'){out.append(ch);continue;}
            int p=Character.toUpperCase(ch)-'A', v=mod(p+(decrypt?-shift:shift),26); char result=(char)('A'+v);
            if(preserveCase&&Character.isLowerCase(ch))result=Character.toLowerCase(result); out.append(result);
            c.step("Ký tự "+out.length(),String.valueOf(ch),String.valueOf(result),p+(decrypt?" − ":" + ")+shift+" mod 26 = "+v);
        }
        c.details.put("normalizedKey",shift); return c.finish(out.toString());
    }
}
