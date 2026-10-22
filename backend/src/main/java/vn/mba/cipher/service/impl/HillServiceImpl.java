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
import vn.mba.cipher.service.HillService;

@Service
public class HillServiceImpl extends AbstractCipherService implements HillService {
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("hill",request);
        return hill(c);
    }
    @Override public String algorithm() { return "hill"; }


        private CryptoResult hill(CryptoContext c){
        prepare(c,true);String matrixText=c.opt("matrix","");require(Set.of("matrix","word").contains(c.opt("keyMode","matrix")),"keyMode","Chế độ khóa Hill không hợp lệ.");int[][] k;
        if(c.opt("keyMode","matrix").equals("word")){
            String key=c.opt("key","").toUpperCase(Locale.ROOT);require(key.matches("[A-Z]{4}|[A-Z]{9}"),"key","Từ khóa Hill cần đúng 4 hoặc 9 chữ A–Z.");int n=key.length()==4?2:3;k=new int[n][n];for(int i=0;i<key.length();i++)k[i/n][i%n]=key.charAt(i)-'A';
        }else{
            String[] rows=matrixText.trim().split("[;\\n]+");int n=rows.length;require(n==2||n==3,"matrix","Chỉ hỗ trợ ma trận vuông 2×2 hoặc 3×3.");k=new int[n][n];
            for(int i=0;i<n;i++){String[] cols=rows[i].trim().split("[ ,]+");require(cols.length==n,"matrix","Số phần tử mỗi hàng phải bằng số hàng.");for(int j=0;j<n;j++)k[i][j]=parseBig(cols[j],"matrix",256).mod(BigInteger.valueOf(26)).intValue();}
        }
        int n=k.length,det=determinant(k),detMod=mod(det,26);require(gcd(detMod,26)==1,"matrix","Ma trận không khả nghịch modulo 26: cần gcd(det(K), 26) = 1.");
        int[][] inv=new int[n][n];int di=inverse(detMod,26);for(int i=0;i<n;i++)for(int j=0;j<n;j++)inv[j][i]=mod(di*(int)Math.pow(-1,i+j)*determinant(minor(k,i,j)),26);
        c.details.put("matrix",k);c.details.put("inverseMatrix",inv);c.details.put("determinant",det);c.details.put("determinantMod26",detMod);
        boolean decrypt=c.op.equals("DECRYPT");if(decrypt)require(c.text.length()%n==0,"input","Số chữ cái bản mã phải chia hết cho kích thước khối.");
        else if(c.text.length()%n!=0){int count=n-c.text.length()%n;c.text+="X".repeat(count);c.warnings.add("Đã thêm "+count+" chữ X để đủ khối; không tự xóa khi giải mã.");}
        int[][] transform=decrypt?inv:k;StringBuilder out=new StringBuilder();
        for(int offset=0;offset<c.text.length();offset+=n){String part=c.text.substring(offset,offset+n);StringBuilder block=new StringBuilder();for(int i=0;i<n;i++){int sum=0;for(int j=0;j<n;j++)sum+=transform[i][j]*(part.charAt(j)-'A');block.append((char)('A'+mod(sum,26)));}out.append(block);c.step("Khối "+(offset/n+1),part,block.toString(),(decrypt?"K⁻¹":"K")+" × vector cột mod 26");}
        if(decrypt)c.warnings.add("Giữ nguyên X cuối bản rõ; không thể tự phân biệt đệm với dữ liệu gốc.");return c.finish(out.toString());
    }
}
