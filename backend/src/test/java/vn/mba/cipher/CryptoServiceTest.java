package vn.mba.cipher;

import vn.mba.cipher.service.CryptoService;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class CryptoServiceTest {
    final CryptoService service=TestCryptoServices.create();
    CryptoResult run(String algorithm,String operation,String input,Map<String,String> options){return service.execute(algorithm,new CryptoRequest(operation,input,options));}
    String enc(String a,String s,Map<String,String> o){return run(a,"ENCRYPT",s,o).result();}
    String dec(String a,String s,Map<String,String> o){return run(a,"DECRYPT",s,o).result();}
    @Test void caesarKnownVectorAndSignedKey(){
        assertEquals("Dwwdfn dw Gdzq!",enc("caesar","Attack at Dawn!",Map.of("k","3")));
        assertEquals("Zab",enc("caesar","Abc",Map.of("k","-27")));
        assertEquals("Đặng 😀",enc("caesar","Đặng 😀",Map.of("k","0")));
        assertEquals("XYZ",enc("caesar","XYZ",Map.of("k","260000000000000000000000000000")));
    }
    @Test void vigenereKnownVectorAndNonLetters(){
        var o=Map.of("key","LEMON");assertEquals("LXFOPV EF RNHR!",enc("vigenere","ATTACK AT DAWN!",o));
        assertEquals("ATTACK AT DAWN!",dec("vigenere","LXFOPV EF RNHR!",o));
        assertThrows(InvalidInput.class,()->enc("vigenere","A",Map.of("key","K3Y")));
    }
    @Test void affineKnownVectorAndInvalidInverse(){
        var o=Map.of("a","5","b","8");assertEquals("IHHWVCSWFRCP",enc("affine","AFFINECIPHER",o));assertEquals("AFFINECIPHER",dec("affine","IHHWVCSWFRCP",o));
        assertThrows(InvalidInput.class,()->enc("affine","A",Map.of("a","13")));
    }
    @Test void playfairKnownVectorAndFiller(){
        var o=Map.of("key","PLAYFAIREXAMPLE");String c=enc("playfair","HIDETHEGOLDINTHETREESTUMP",o);
        assertEquals("BMODZBXDNABEKUDMUIXMMOUVIF",c);
        assertEquals("HIDETHEGOLDINTHETREXESTUMP",dec("playfair",c,o));
        var r=run("playfair","ENCRYPT","XX",o);assertEquals("XQXQ",r.details().get("preparedInput"));
        assertEquals("XQXQ",dec("playfair",r.result(),o));
        assertThrows(InvalidInput.class,()->dec("playfair","ABC",o));
    }
    @Test void transpositionKnownVectorRaggedUnicodeAndPadding(){
        var o=Map.of("key","3 1 2","padding","false");assertEquals("TKAATC",enc("transposition","ATTACK",o));
        for(String input:List.of("A","AB","ABCDE","Xin chào 😀🌍!",""))assertEquals(input,dec("transposition",enc("transposition",input,o),o));
        var padded=Map.of("key","3 1 2","padding","true");assertEquals("AXX",dec("transposition",enc("transposition","A",padded),padded));
        assertThrows(InvalidInput.class,()->enc("transposition","A",Map.of("key","1 1")));
    }
    @Test void hillKnownVectorsTwoAndThreeDimensions(){
        var o=Map.of("matrix","3 3;2 5");assertEquals("TC",enc("hill","HI",o));assertEquals("HI",dec("hill","TC",o));
        var o3=Map.of("keyMode","word","key","GYBNQKURP");assertEquals("POH",enc("hill","ACT",o3));assertEquals("ACT",dec("hill","POH",o3));
        assertEquals("HELLOX",dec("hill",enc("hill","HELLO",o),o));
        assertThrows(InvalidInput.class,()->enc("hill","ACT",Map.of("matrix","2 0;0 1")));
        assertThrows(InvalidInput.class,()->dec("hill","A",o));
    }
    @Test void desStandardKnownVectorAndTrace(){
        var o=Map.of("key","133457799BBCDFF1","mode","ECB","padding","NoPadding","format","HEX");
        var r=run("des","ENCRYPT","0123456789ABCDEF",o);assertEquals("85E813540F0AB405",r.result());assertTrue(r.steps().size()>=16);
        assertEquals("0123456789ABCDEF",dec("des",r.result(),o));
    }
    @Test void desCbcUtf8AndPadding(){
        var o=Map.of("key","133457799BBCDFF1","mode","CBC","iv","0102030405060708","format","TEXT");
        for(String input:List.of("","12345678","Tiếng Việt 😀"))assertEquals(input,dec("des",enc("des",input,o),o));
        assertThrows(InvalidInput.class,()->enc("des","A",Map.of("key","123")));
        assertThrows(InvalidInput.class,()->enc("des","GG",Map.of("key","133457799BBCDFF1","mode","ECB","format","HEX")));
    }
    @Test void rsaTextbookKnownVectorAndBounds(){
        var o=Map.of("p","61","q","53","e","17");assertEquals("2790",enc("rsa","65",o));assertEquals("65",dec("rsa","2790",o));
        assertEquals("0",enc("rsa","0",o));assertThrows(InvalidInput.class,()->enc("rsa","3233",o));
        assertThrows(InvalidInput.class,()->enc("rsa","65",Map.of("p","61","q","61","e","17")));
        assertThrows(InvalidInput.class,()->enc("rsa","65",Map.of("p","61","q","53","e","12")));
    }
    @Test void rsaOaepAndPss(){
        var keys=service.generateRsaKeys();Map<String,String> o=new HashMap<>(keys);o.put("rsaMode","text");String input="Báo cáo M.B.A 😀";
        assertEquals(input,dec("rsa",enc("rsa",input,o),o));
        String sig=run("rsa","SIGN",input,o).result();o.put("signature",sig);
        assertEquals(true,run("rsa","VERIFY",input,o).details().get("valid"));
        assertEquals(false,run("rsa","VERIFY",input+"!",o).details().get("valid"));
        o.put("signature","AA==");assertEquals(false,run("rsa","VERIFY",input,o).details().get("valid"));
        assertThrows(InvalidInput.class,()->enc("rsa","a".repeat(191),o));
    }
    @Test void dhKnownVectorAndExternalMismatch(){
        var r=run("dh","EXCHANGE","HELLO",Map.of("p","23","g","5","a","6","b","15"));
        assertEquals("8",r.details().get("publicA"));assertEquals("19",r.details().get("publicB"));assertEquals("2",r.details().get("secretA"));assertEquals(true,r.details().get("match"));
        assertEquals("JGNNQ",r.details().get("caesarDemo"));
        assertEquals(false,run("dh","EXCHANGE","",Map.of("publicA","7")).details().get("match"));
        assertThrows(InvalidInput.class,()->run("dh","EXCHANGE","",Map.of("g","4")));
        assertThrows(InvalidInput.class,()->run("dh","EXCHANGE","",Map.of("publicB","1")));
    }
    @Test void generatedDhParametersExchange(){
        var parameters=service.generateDhParameters();var r=run("dh","EXCHANGE","",parameters);assertEquals(true,r.details().get("match"));
    }
    @Test void rejectsMalformedOptionsAndOverlongInputs(){
        assertThrows(InvalidInput.class,()->enc("caesar","A",Map.of("k","abc")));
        assertThrows(InvalidInput.class,()->enc("caesar","A",Map.of("preserveCase","maybe")));
        assertThrows(InvalidInput.class,()->enc("hill","A",Map.of("keyMode","invalid")));
        assertThrows(InvalidInput.class,()->enc("caesar","A".repeat(100001),Map.of()));
        assertThrows(InvalidInput.class,()->enc("des","A",Map.of("format","BAD")));
        assertThrows(InvalidInput.class,()->run("dh","ENCRYPT","",Map.of()));
    }
    @Test void stepOutputIsBoundedButResultComplete(){
        var r=run("caesar","ENCRYPT","A".repeat(1000),Map.of());assertEquals("D".repeat(1000),r.result());assertEquals(80,r.steps().size());assertFalse(r.warnings().isEmpty());
    }
}
