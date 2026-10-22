package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.service.AbstractCipherService;
import vn.mba.cipher.service.CryptoContext;
import vn.mba.cipher.service.VigenereService;
import java.math.BigInteger;
import java.util.Locale;

@Service
public class VigenereServiceImpl extends AbstractCipherService implements VigenereService {
    @Override public String algorithm() { return "vigenere"; }
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("vigenere",request);
        prepare(c,false); boolean decrypt=c.op.equals("DECRYPT"), preserveCase=c.bool("preserveCase",true);
        String key=c.opt("key","").toUpperCase(Locale.ROOT); require(key.matches("[A-Z]+"),"key","Từ khóa phải chứa ít nhất một chữ và chỉ gồm A–Z.");
        StringBuilder out=new StringBuilder(); int ki=0;
        for(char ch:c.text.toCharArray()){
            if(!Character.isLetter(ch)||Character.toUpperCase(ch)<'A'||Character.toUpperCase(ch)>'Z'){out.append(ch);continue;}
            int p=Character.toUpperCase(ch)-'A', shift=key.charAt(ki++%key.length())-'A', v=mod(p+(decrypt?-shift:shift),26); char result=(char)('A'+v);
            if(preserveCase&&Character.isLowerCase(ch))result=Character.toLowerCase(result); out.append(result);
            c.step("Ký tự "+out.length(),String.valueOf(ch),String.valueOf(result),p+(decrypt?" − ":" + ")+shift+" mod 26 = "+v);
        }
        return c.finish(out.toString());
    }
}
