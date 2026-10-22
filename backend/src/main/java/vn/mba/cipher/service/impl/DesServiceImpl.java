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
import vn.mba.cipher.service.DesService;

@Service
public class DesServiceImpl extends AbstractCipherService implements DesService {
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("des",request);
        return des(c);
    }
    @Override public String algorithm() { return "des"; }


        private CryptoResult des(CryptoContext c){
        String mode=c.opt("mode","CBC").toUpperCase(Locale.ROOT),padding=c.opt("padding","PKCS5Padding");
        require(Set.of("ECB","CBC").contains(mode),"mode","DES chỉ hỗ trợ ECB hoặc CBC.");require(Set.of("PKCS5Padding","NoPadding").contains(padding),"padding","Padding không hợp lệ.");
        String keyFormat=c.opt("keyFormat","HEX");require(Set.of("HEX","TEXT").contains(keyFormat),"keyFormat","Định dạng khóa không hợp lệ.");
        byte[] key=keyFormat.equals("HEX")?hex(c.opt("key",""),"key"):c.opt("key","").getBytes(StandardCharsets.UTF_8);require(key.length==8,"key","Khóa DES phải đúng 8 byte (16 ký tự HEX).");
        String format=c.opt("format","TEXT");require(Set.of("HEX","TEXT").contains(format),"format","Định dạng chỉ hỗ trợ TEXT hoặc HEX.");boolean decrypt=c.op.equals("DECRYPT");
        byte[] data=format.equals("HEX")?hex(c.text,"input"):decrypt?base64(c.text,"input"):c.text.getBytes(StandardCharsets.UTF_8);
        require(!decrypt||data.length%8==0&&(data.length>0||padding.equals("NoPadding")),"input","Bản mã DES phải có số byte chia hết cho 8; bản mã PKCS#5 không được rỗng.");require(!padding.equals("NoPadding")||data.length%8==0,"input","NoPadding yêu cầu số byte chia hết cho 8.");
        byte[] iv=null;if(mode.equals("CBC")){iv=hex(c.opt("iv",""),"iv");require(iv.length==8,"iv","IV của DES-CBC phải đúng 8 byte (16 ký tự HEX).");}
        try{
            Cipher cipher=Cipher.getInstance("DES/"+mode+"/"+padding);SecretKeySpec secret=new SecretKeySpec(key,"DES");
            if(iv==null)cipher.init(decrypt?Cipher.DECRYPT_MODE:Cipher.ENCRYPT_MODE,secret);else cipher.init(decrypt?Cipher.DECRYPT_MODE:Cipher.ENCRYPT_MODE,secret,new IvParameterSpec(iv));
            byte[] result=cipher.doFinal(data);c.details.put("inputBytes",data.length);c.details.put("outputBytes",result.length);c.details.put("transformation",cipher.getAlgorithm());c.details.put("keyParityValid",DESKeySpec.isParityAdjusted(key,0));
            if(DESKeySpec.isWeak(key,0))c.warnings.add("Khóa DES yếu hoặc bán yếu; chỉ sử dụng để thực hành.");
            c.warnings.add("DES có khóa hiệu dụng 56 bit, chỉ dùng cho học tập. Chế độ TEXT mã hóa ra Base64; HEX mã hóa ra HEX.");
            DesTrace.append(c.steps,data,key,iv,decrypt,padding);
            String out=format.equals("HEX")?HexFormat.of().withUpperCase().formatHex(result):decrypt?utf8(result):Base64.getEncoder().encodeToString(result);
            return c.finish(out);
        }catch(BadPaddingException e){throw new InvalidInput("input","Sai khóa, IV hoặc padding của bản mã DES.");}catch(GeneralSecurityException e){throw new InvalidInput("input","Không thể xử lý DES với các tham số đã nhập.");}
    }
}
