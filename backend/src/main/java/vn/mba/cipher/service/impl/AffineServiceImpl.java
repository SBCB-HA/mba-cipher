package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.service.AbstractCipherService;
import vn.mba.cipher.service.CryptoContext;
import vn.mba.cipher.service.AffineService;
import java.math.BigInteger;
import java.util.Locale;

@Service
public class AffineServiceImpl extends AbstractCipherService implements AffineService {
    @Override public String algorithm() { return "affine"; }
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("affine",request);
        prepare(c,false); boolean decrypt=c.op.equals("DECRYPT"), preserveCase=c.bool("preserveCase",true);
        int a=big(c,"a","5").mod(BigInteger.valueOf(26)).intValue(), b=big(c,"b","8").mod(BigInteger.valueOf(26)).intValue();
        require(gcd(a,26)==1,"a","Khóa a không hợp lệ: gcd(a, 26) phải bằng 1."); int inv=inverse(a,26); c.details.put("inverseA",inv);
        StringBuilder out=new StringBuilder();
        for(char ch:c.text.toCharArray()){
            if(!Character.isLetter(ch)||Character.toUpperCase(ch)<'A'||Character.toUpperCase(ch)>'Z'){out.append(ch);continue;}
            int p=Character.toUpperCase(ch)-'A', v=mod(decrypt?inv*(p-b):a*p+b,26); char result=(char)('A'+v);
            if(preserveCase&&Character.isLowerCase(ch))result=Character.toLowerCase(result); out.append(result);
            String calculation=decrypt?inv+" × ("+p+" − "+b+") mod 26 = "+v:a+" × "+p+" + "+b+" mod 26 = "+v;
            c.step("Ký tự "+out.length(),String.valueOf(ch),String.valueOf(result),calculation);
        }
        c.details.put("a",a); c.details.put("b",b); return c.finish(out.toString());
    }
}
