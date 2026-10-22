package vn.mba.cipher.service;

import vn.mba.cipher.*;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.security.*;
import java.security.spec.*;
import java.text.Normalizer;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

public abstract class AbstractCipherService implements CipherAlgorithmService {
    protected static final BigInteger TWO=BigInteger.TWO;
    protected static final SecureRandom RANDOM=new SecureRandom();
    protected CryptoContext context(String algorithm,CryptoRequest request) {
        require(request!=null&&request.operation()!=null&&request.input()!=null&&request.options()!=null,"request","Thiếu dữ liệu đầu vào.");
        require(request.input().length()<=100000,"input","Dữ liệu tối đa 100.000 ký tự.");
        for(var e:request.options().entrySet())require(e.getValue()!=null&&e.getValue().length()<=20000,"options","Tham số rỗng hoặc quá dài.");
        CryptoContext c=new CryptoContext(algorithm,request);
        require(Set.of("ENCRYPT","DECRYPT","SIGN","VERIFY","EXCHANGE").contains(c.op),"operation","Thao tác không được hỗ trợ.");
        if(!algorithm.equals("rsa")&&!algorithm.equals("dh"))require(Set.of("ENCRYPT","DECRYPT").contains(c.op),"operation","Thuật toán chỉ hỗ trợ mã hóa và giải mã.");
        return c;
    }
    protected static void require(boolean condition,String field,String message){if(!condition)throw new InvalidInput(field,message);}
    protected static int mod(int x,int m){return Math.floorMod(x,m);}
    protected static int gcd(int a,int b){return BigInteger.valueOf(a).gcd(BigInteger.valueOf(b)).intValue();}
    protected static int inverse(int x,int m){return BigInteger.valueOf(x).modInverse(BigInteger.valueOf(m)).intValue();}
    protected static BigInteger big(CryptoContext c,String field,String fallback){return parseBig(c.opt(field,fallback),field,8192);}
    protected static BigInteger parseBig(String text,String field,int maxBits){require(text!=null&&text.matches("-?\\d{1,2500}"),field,"Tham số "+field+" phải là số nguyên (tối đa 2.500 chữ số).");BigInteger n=new BigInteger(text);require(n.bitLength()<=maxBits,field,"Tham số "+field+" vượt giới hạn "+maxBits+" bit.");return n;}
    protected static int small(CryptoContext c,String field,int fallback,int min,int max){
        BigInteger b=big(c,field,String.valueOf(fallback));require(b.compareTo(BigInteger.valueOf(min))>=0&&b.compareTo(BigInteger.valueOf(max))<=0,field,"Tham số "+field+" phải nằm trong ["+min+", "+max+"].");return b.intValue();
    }
    protected static String ascii(String s){return Normalizer.normalize(s.replace('đ','d').replace('Đ','D'),Normalizer.Form.NFD).replaceAll("\\p{M}","");}
    protected static String letters(String s){return s.toUpperCase(Locale.ROOT).replaceAll("[^A-Z]","");}
    protected static void prepare(CryptoContext c,boolean onlyLetters){
        String before=c.text;if(c.bool("stripAccents",false))c.text=ascii(c.text);
        if(onlyLetters)c.text=letters(c.text);
        if(!before.equals(c.text))c.warnings.add("Đầu vào đã được chuẩn hóa; dấu, ký tự bị loại hoặc chữ hoa/thường không thể tự khôi phục.");
    }
    protected static int determinant(int[][] matrix){
        int n=matrix.length;if(n==1)return matrix[0][0];int total=0;for(int j=0;j<n;j++)total+=(j%2==0?1:-1)*matrix[0][j]*determinant(minor(matrix,0,j));return total;
    }
    protected static int[][] minor(int[][] m,int row,int col){int n=m.length;int[][] out=new int[n-1][n-1];for(int i=0,r=0;i<n;i++){if(i==row)continue;for(int j=0,k=0;j<n;j++){if(j!=col)out[r][k++]=m[i][j];}r++;}return out;}
    protected static byte[] hex(String value,String field){require(value!=null&&value.length()%2==0&&value.matches("[0-9a-fA-F]*"),field,"HEX phải gồm đủ cặp ký tự 0–9, A–F; không chứa khoảng trắng.");return HexFormat.of().parseHex(value);}
    protected static byte[] base64(String value,String field){try{return Base64.getDecoder().decode(value);}catch(IllegalArgumentException e){throw new InvalidInput(field,"Dữ liệu Base64 không hợp lệ.");}}
    protected static String utf8(byte[] value){try{return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(value)).toString();}catch(CharacterCodingException e){throw new InvalidInput("input","Kết quả không phải UTF-8 hợp lệ; hãy chọn đầu ra HEX hoặc kiểm tra khóa.");}}
    protected static byte[] pem(String value,String label){String raw=value.replace("-----BEGIN "+label+"-----","").replace("-----END "+label+"-----","").replaceAll("\\s","");return base64(raw,"key");}
    protected static PublicKey publicKey(String value)throws GeneralSecurityException {PublicKey key=KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(pem(value,"PUBLIC KEY")));require(((java.security.interfaces.RSAKey)key).getModulus().bitLength()>=2048&&((java.security.interfaces.RSAKey)key).getModulus().bitLength()<=4096,"publicKey","Khóa RSA văn bản cần từ 2048 đến 4096 bit.");return key;}
    protected static PrivateKey privateKey(String value)throws GeneralSecurityException {PrivateKey key=KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pem(value,"PRIVATE KEY")));require(((java.security.interfaces.RSAKey)key).getModulus().bitLength()>=2048&&((java.security.interfaces.RSAKey)key).getModulus().bitLength()<=4096,"privateKey","Khóa RSA văn bản cần từ 2048 đến 4096 bit.");return key;}
    protected static String encodePem(byte[] data,String label){return "-----BEGIN "+label+"-----\n"+Base64.getMimeEncoder(64,new byte[]{'\n'}).encodeToString(data)+"\n-----END "+label+"-----";}
    protected static BigInteger randomExponent(BigInteger p){BigInteger a;do{a=new BigInteger(p.bitLength(),RANDOM);}while(a.compareTo(TWO)<0||a.compareTo(p.subtract(BigInteger.ONE))>=0||a.equals(p.subtract(BigInteger.ONE).divide(TWO)));return a;}
}
