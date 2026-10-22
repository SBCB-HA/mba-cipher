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
import vn.mba.cipher.service.PlayfairService;

@Service
public class PlayfairServiceImpl extends AbstractCipherService implements PlayfairService {
    @Override public CryptoResult execute(CryptoRequest request) {
        CryptoContext c=context("playfair",request);
        return playfair(c);
    }
    @Override public String algorithm() { return "playfair"; }


        private CryptoResult playfair(CryptoContext c){
        prepare(c,true);c.text=c.text.replace('J','I');String key=c.opt("key","").toUpperCase(Locale.ROOT);
        require(key.matches("[A-Z]+"),"key","Khóa Playfair chỉ gồm A–Z và không rỗng.");
        LinkedHashSet<Character> chars=new LinkedHashSet<>();for(char ch:(key.replace('J','I')+"ABCDEFGHIKLMNOPQRSTUVWXYZ").toCharArray())chars.add(ch);
        StringBuilder sb=new StringBuilder();chars.forEach(sb::append);String board=sb.toString();
        List<String> rows=new ArrayList<>();for(int i=0;i<5;i++)rows.add(board.substring(i*5,i*5+5));c.details.put("keySquare",rows);
        boolean decrypt=c.op.equals("DECRYPT");StringBuilder prepared=new StringBuilder();
        if(decrypt){require(c.text.length()%2==0,"input","Bản mã Playfair phải có số chữ cái chẵn.");prepared.append(c.text);}
        else for(int i=0;i<c.text.length();){char x=c.text.charAt(i);char filler=x=='X'?'Q':'X';if(i+1==c.text.length()){prepared.append(x).append(filler);i++;}else if(x==c.text.charAt(i+1)){prepared.append(x).append(filler);i++;}else{prepared.append(x).append(c.text.charAt(i+1));i+=2;}}
        if(!prepared.toString().equals(c.text))c.warnings.add("Đã thêm ký tự đệm X (hoặc Q cho chữ X). Giải mã giữ nguyên đệm để tránh mất dữ liệu.");
        c.details.put("preparedInput",prepared.toString());c.warnings.add("I và J dùng chung một ô; không thể tự khôi phục phân biệt I/J.");StringBuilder out=new StringBuilder();int delta=decrypt?-1:1;
        for(int i=0;i<prepared.length();i+=2){char x=prepared.charAt(i),y=prepared.charAt(i+1);int u=board.indexOf(x),v=board.indexOf(y),r1=u/5,c1=u%5,r2=v/5,c2=v%5;String rule;
            if(r1==r2){c1=mod(c1+delta,5);c2=mod(c2+delta,5);rule="Cùng hàng: dịch "+(decrypt?"trái":"phải");}
            else if(c1==c2){r1=mod(r1+delta,5);r2=mod(r2+delta,5);rule="Cùng cột: dịch "+(decrypt?"lên":"xuống");}
            else {int t=c1;c1=c2;c2=t;rule="Hình chữ nhật: đổi cột";}
            String pair=""+board.charAt(r1*5+c1)+board.charAt(r2*5+c2);out.append(pair);c.step("Cặp "+(i/2+1),""+x+y,pair,rule);
        }
        return c.finish(out.toString());
    }
}
