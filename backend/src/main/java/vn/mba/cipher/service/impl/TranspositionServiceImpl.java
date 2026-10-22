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
import vn.mba.cipher.service.TranspositionService;

@Service
public class TranspositionServiceImpl extends AbstractCipherService implements TranspositionService {
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("transposition",request);
        return transposition(c);
    }
    @Override public String algorithm() { return "transposition"; }


        private CryptoResult transposition(CryptoContext c){
        String[] tokens=c.opt("key","").trim().split("[ ,;]+");require(tokens.length>=2&&tokens.length<=32,"key","Khóa cần từ 2 đến 32 cột.");
        int n=tokens.length;int[] order=new int[n];Set<Integer> seen=new HashSet<>();
        for(int i=0;i<n;i++){try{order[i]=Integer.parseInt(tokens[i])-1;}catch(NumberFormatException e){throw new InvalidInput("key","Khóa phải là các số nguyên từ 1 đến n.");}require(order[i]>=0&&order[i]<n&&seen.add(order[i]),"key","Khóa phải là hoán vị đầy đủ từ 1 đến n, không trùng.");}
        prepare(c,false);boolean pad=c.bool("padding",true),decrypt=c.op.equals("DECRYPT");
        int[] points=c.text.codePoints().toArray();int length=points.length;StringBuilder out=new StringBuilder();
        if(!decrypt){
            if(pad&&length%n!=0){int count=n-length%n;c.text+="X".repeat(count);points=c.text.codePoints().toArray();c.warnings.add("Đã thêm "+count+" ký tự X; giải mã không tự xóa đệm.");}
            for(int column:order){StringBuilder part=new StringBuilder();for(int i=column;i<points.length;i+=n)part.appendCodePoint(points[i]);out.append(part);c.step("Cột "+(column+1),"Đọc từ trên xuống",part.toString(),"Thứ tự khóa hoán vị");}
        }else{
            require(!pad||length%n==0,"input","Bản mã có đệm phải có độ dài chia hết cho số cột.");
            int rows=length/n,remainder=length%n,offset=0;int[][] columns=new int[n][];
            for(int column:order){int size=rows+(column<remainder?1:0);columns[column]=Arrays.copyOfRange(points,offset,offset+size);offset+=size;c.step("Cột "+(column+1),new String(columns[column],0,size),"Điền vào bảng","Độ dài cột = "+size);}
            for(int row=0;row<rows+(remainder>0?1:0);row++)for(int j=0;j<n;j++)if(row<columns[j].length)out.appendCodePoint(columns[j][row]);
            if(pad)c.warnings.add("Đệm X được giữ nguyên vì không thể phân biệt với chữ X gốc.");
        }
        c.details.put("columns",n);c.details.put("padding",pad);return c.finish(out.toString());
    }
}
