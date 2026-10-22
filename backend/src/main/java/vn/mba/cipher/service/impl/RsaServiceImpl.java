package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.InvalidInput;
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
import vn.mba.cipher.service.RsaService;

@Service
public class RsaServiceImpl extends AbstractCipherService implements RsaService {
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("rsa",request);
        return rsa(c);
    }
    @Override public String algorithm() { return "rsa"; }


        private CryptoResult rsa(CryptoContext c){
        String rsaMode=c.opt("rsaMode","number");require(Set.of("number","text").contains(rsaMode),"rsaMode","Chế độ RSA không hợp lệ.");
        if(rsaMode.equals("text"))return rsaText(c);
        require(Set.of("ENCRYPT","DECRYPT").contains(c.op),"operation","Ký/xác minh dùng chế độ văn bản RSA-PSS.");
        require(Set.of("primes","public").contains(c.opt("keySource","primes")),"keySource","Nguồn khóa RSA không hợp lệ.");
        BigInteger n,e,d=null;
        if(c.opt("keySource","primes").equals("public")){
            require(c.op.equals("ENCRYPT"),"keySource","Nhập n,e chỉ hỗ trợ mã hóa số.");n=big(c,"n","0");e=big(c,"e","65537");require(n.compareTo(TWO)>0&&e.compareTo(BigInteger.ONE)>0&&e.compareTo(n)<0,"n","Cần n > 2 và 1 < e < n.");
        }else{
            BigInteger p=big(c,"p","61"),q=big(c,"q","53");require(p.signum()>0&&q.signum()>0&&p.bitLength()<=1024&&q.bitLength()<=1024,"p","p,q phải là số dương, tối đa 1024 bit.");
            require(!p.equals(q)&&p.isProbablePrime(100)&&q.isProbablePrime(100),"p","p và q phải là hai số nguyên tố khác nhau.");
            require(p.compareTo(TWO)>0&&q.compareTo(TWO)>0,"p","RSA yêu cầu các số nguyên tố lẻ lớn hơn 2.");n=p.multiply(q);BigInteger phi=p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));e=big(c,"e","17");
            require(e.compareTo(BigInteger.ONE)>0&&e.compareTo(phi)<0&&e.gcd(phi).equals(BigInteger.ONE),"e","Cần 1 < e < φ(n) và gcd(e, φ(n)) = 1.");d=e.modInverse(phi);c.details.put("phi",phi.toString());c.details.put("d",d.toString());c.step("Sinh khóa",p+" × "+q,n.toString(),"n = pq; d = e⁻¹ mod φ(n)");
        }
        BigInteger input=parseBig(c.text.trim(),"input",8192);require(input.signum()>=0&&input.compareTo(n)<0,"input","Số đầu vào phải thuộc [0, n − 1].");
        BigInteger exponent=c.op.equals("ENCRYPT")?e:d,result=input.modPow(exponent,n);c.details.put("n",n.toString());c.details.put("e",e.toString());c.step("Lũy thừa modulo",input.toString(),result.toString(),"x^"+exponent+" mod "+n);c.warnings.add("RSA số nguyên là mô hình học tập không có padding. Dùng chế độ văn bản OAEP cho thao tác qua thư viện.");return c.finish(result.toString());
    }
        private CryptoResult rsaText(CryptoContext c){
        try{
            if(c.op.equals("SIGN")||c.op.equals("VERIFY")){
                Signature signature=Signature.getInstance("RSASSA-PSS");signature.setParameter(new PSSParameterSpec("SHA-256","MGF1",MGF1ParameterSpec.SHA256,32,1));
                if(c.op.equals("SIGN")){signature.initSign(privateKey(c.opt("privateKey","")),RANDOM);signature.update(c.text.getBytes(StandardCharsets.UTF_8));c.details.put("scheme","RSA-PSS / SHA-256 / salt 32 byte");return c.finish(Base64.getEncoder().encodeToString(signature.sign()));}
                signature.initVerify(publicKey(c.opt("publicKey","")));signature.update(c.text.getBytes(StandardCharsets.UTF_8));byte[] sig=base64(c.opt("signature",""),"signature");boolean valid;try{valid=signature.verify(sig);}catch(SignatureException ex){valid=false;}c.details.put("valid",valid);return c.finish(valid?"Chữ ký hợp lệ":"Chữ ký không hợp lệ");
            }
            Cipher cipher=Cipher.getInstance("RSA/ECB/OAEPPadding");OAEPParameterSpec spec=new OAEPParameterSpec("SHA-256","MGF1",MGF1ParameterSpec.SHA256,PSource.PSpecified.DEFAULT);
            if(c.op.equals("ENCRYPT")){
                PublicKey key=publicKey(c.opt("publicKey",""));int bytes=(((java.security.interfaces.RSAKey)key).getModulus().bitLength()+7)/8,max=bytes-2*32-2;byte[] data=c.text.getBytes(StandardCharsets.UTF_8);
                require(data.length<=max,"input","RSA-OAEP với khóa này chỉ hỗ trợ tối đa "+max+" byte UTF-8 mỗi lần. Hãy rút ngắn thông điệp.");cipher.init(Cipher.ENCRYPT_MODE,key,spec,RANDOM);c.details.put("maxInputBytes",max);c.details.put("inputBytes",data.length);c.details.put("scheme","RSA-OAEP / SHA-256 / MGF1-SHA256");return c.finish(Base64.getEncoder().encodeToString(cipher.doFinal(data)));
            }
            require(c.op.equals("DECRYPT"),"operation","Thao tác RSA không hợp lệ.");PrivateKey key=privateKey(c.opt("privateKey",""));cipher.init(Cipher.DECRYPT_MODE,key,spec);c.details.put("scheme","RSA-OAEP / SHA-256 / MGF1-SHA256");return c.finish(utf8(cipher.doFinal(base64(c.text,"input"))));
        }catch(GeneralSecurityException e){throw new InvalidInput("key","Khóa PEM không hợp lệ, không khớp, hoặc bản mã/chữ ký bị thay đổi.");}
    }
        @Override public Map<String,String> generateRsaKeys(){
        try{KeyPairGenerator generator=KeyPairGenerator.getInstance("RSA");generator.initialize(2048,RANDOM);KeyPair pair=generator.generateKeyPair();return Map.of("publicKey",encodePem(pair.getPublic().getEncoded(),"PUBLIC KEY"),"privateKey",encodePem(pair.getPrivate().getEncoded(),"PRIVATE KEY"));}catch(GeneralSecurityException e){throw new IllegalStateException("Không thể tạo khóa RSA",e);}
    }
}
