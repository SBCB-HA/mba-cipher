package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.service.AbstractCipherService;
import vn.mba.cipher.service.CryptoContext;
import vn.mba.cipher.DesTrace;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import vn.mba.cipher.service.DiffieHellmanService;
import vn.mba.cipher.service.CaesarService;

@Service
public class DiffieHellmanServiceImpl extends AbstractCipherService implements DiffieHellmanService {
    private final CaesarService caesarService;
    public DiffieHellmanServiceImpl(CaesarService caesarService) { this.caesarService=caesarService; }
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("dh",request);
        return dh(c);
    }
    @Override public String algorithm() { return "dh"; }


        private CryptoResult dh(CryptoContext c){
        require(c.op.equals("EXCHANGE"),"operation","Diffie–Hellman dùng thao tác EXCHANGE.");BigInteger p=big(c,"p","23"),g=big(c,"g","5"),a=big(c,"a","6"),b=big(c,"b","15");
        require(p.bitLength()<=512&&p.compareTo(BigInteger.valueOf(5))>=0&&p.isProbablePrime(100),"p","p phải nguyên tố, từ 5 đến 512 bit.");
        require(g.compareTo(TWO)>=0&&g.compareTo(p.subtract(BigInteger.ONE))<0,"g","Cần 2 ≤ g < p − 1.");
        BigInteger order=p.subtract(BigInteger.ONE),half=order.divide(TWO);
        if(p.bitLength()<=20){long n=order.longValue();List<Long> factors=new ArrayList<>();for(long d=2;d*d<=n;d++)if(n%d==0){factors.add(d);while(n%d==0)n/=d;}if(n>1)factors.add(n);for(long f:factors)require(!g.modPow(order.divide(BigInteger.valueOf(f)),p).equals(BigInteger.ONE),"g","g không phải phần tử sinh của nhóm modulo p.");}
        else {require(half.isProbablePrime(100),"p","Với p lớn, hãy dùng safe prime p = 2q + 1 (q nguyên tố) hoặc bấm sinh tham số.");require(!g.modPow(TWO,p).equals(BigInteger.ONE)&&!g.modPow(half,p).equals(BigInteger.ONE),"g","g phải sinh nhóm có bậc p − 1.");}
        require(a.compareTo(TWO)>=0&&a.compareTo(p.subtract(BigInteger.ONE))<0&&b.compareTo(TWO)>=0&&b.compareTo(p.subtract(BigInteger.ONE))<0,"a","Bí mật a,b phải nằm trong [2, p − 2].");
        BigInteger A=g.modPow(a,p),B=g.modPow(b,p);String externalA=c.opt("publicA",""),externalB=c.opt("publicB","");
        if(!externalA.isBlank())A=parseBig(externalA,"publicA",512);if(!externalB.isBlank())B=parseBig(externalB,"publicB",512);
        for(BigInteger value:List.of(A,B))require(value.compareTo(BigInteger.ONE)>0&&value.compareTo(p.subtract(BigInteger.ONE))<0,"publicKey","Khóa công khai nhận được phải nằm trong [2, p − 2]; loại phần tử tầm thường 0, 1, p−1.");
        BigInteger sa=B.modPow(a,p),sb=A.modPow(b,p);boolean equal=sa.equals(sb);c.details.put("publicA",A.toString());c.details.put("publicB",B.toString());c.details.put("secretA",sa.toString());c.details.put("secretB",sb.toString());c.details.put("match",equal);
        c.step("Alice công khai",g+"^"+a,A.toString(),"A = g^a mod p (hoặc khóa công khai đã nhập)");c.step("Bob công khai",g+"^"+b,B.toString(),"B = g^b mod p (hoặc khóa công khai đã nhập)");c.step("Alice tính",B+"^"+a,sa.toString(),"S_A = B^a mod p");c.step("Bob tính",A+"^"+b,sb.toString(),"S_B = A^b mod p");
        c.warnings.add("Mô phỏng DH nhóm nhỏ, không xác thực danh tính. Các khóa bí mật được hiển thị chỉ phục vụ học tập.");
        if(equal){int k=sa.mod(BigInteger.valueOf(26)).intValue();c.details.put("caesarKey",k);if(!c.text.isEmpty()){CryptoResult demo=caesarService.execute(new CryptoRequest("ENCRYPT",c.text,Map.of("k",String.valueOf(k))));c.details.put("caesarDemo",demo.result());}}
        else c.warnings.add("Hai bí mật không khớp; kiểm tra khóa công khai nhận được.");
        return c.finish("Alice: "+sa+"\nBob:   "+sb+"\n"+(equal?"Hai bên có cùng bí mật.":"Hai bí mật KHÔNG khớp."));
    }
        @Override public Map<String,String> generateDhParameters(){
        BigInteger q,p;do{q=BigInteger.probablePrime(127,RANDOM);p=q.multiply(TWO).add(BigInteger.ONE);}while(!p.isProbablePrime(100));
        BigInteger g=TWO;while(g.modPow(TWO,p).equals(BigInteger.ONE)||g.modPow(q,p).equals(BigInteger.ONE))g=g.add(BigInteger.ONE);
        BigInteger a=randomExponent(p),b=randomExponent(p);return Map.of("p",p.toString(),"g",g.toString(),"a",a.toString(),"b",b.toString());
    }
}
