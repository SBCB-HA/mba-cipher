package vn.mba.cipher;

import vn.mba.cipher.service.CryptoService;

import org.junit.jupiter.api.Test;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class CryptoEdgeCaseTest {
    private final CryptoService service = TestCryptoServices.create();

    private CryptoResult run(String algorithm, String operation, String input, Map<String,String> options) {
        return service.execute(algorithm, new CryptoRequest(operation, input, options));
    }

    @Test void longHexInputDoesNotOverflowRegexStack() {
        var options = Map.of("key", "133457799BBCDFF1", "mode", "ECB",
                "format", "HEX", "padding", "NoPadding");
        String plain = "0123456789ABCDEF".repeat(6250);
        var encrypted = run("des", "ENCRYPT", plain, options);
        assertEquals(100000, encrypted.result().length());
        assertEquals("85E813540F0AB405".repeat(6250), encrypted.result());
        assertEquals(plain, run("des", "DECRYPT", encrypted.result(), options).result());
        assertEquals(18, encrypted.steps().size());
    }

    @Test void emptyDesNoPaddingHasNoInventedBlock() {
        var options = Map.of("key", "133457799BBCDFF1", "mode", "ECB",
                "format", "HEX", "padding", "NoPadding");
        var encrypted = run("des", "ENCRYPT", "", options);
        assertEquals("", encrypted.result());
        assertTrue(encrypted.steps().isEmpty());
        var decrypted = run("des", "DECRYPT", "", options);
        assertEquals("", decrypted.result());
        assertTrue(decrypted.steps().isEmpty());
    }

    @Test void desFirstBlockRoundTraceMatchesJcaForEcbAndCbc() {
        var random = new Random(0x4d4241);
        for (String mode : List.of("ECB", "CBC")) {
            for (int i = 0; i < 16; i++) {
                byte[] input = new byte[24], key = new byte[8], iv = new byte[8];
                random.nextBytes(input); random.nextBytes(key); random.nextBytes(iv);
                var hex = HexFormat.of().withUpperCase();
                var options = Map.of("key", hex.formatHex(key), "mode", mode,
                        "iv", hex.formatHex(iv), "format", "HEX", "padding", "NoPadding");
                String plain = hex.formatHex(input);
                var encrypted = run("des", "ENCRYPT", plain, options);
                assertEquals(encrypted.result().substring(0, 16), encrypted.steps().getLast().get("output"));
                var decrypted = run("des", "DECRYPT", encrypted.result(), options);
                assertEquals(plain, decrypted.result());
                assertEquals(plain.substring(0, 16), decrypted.steps().getLast().get("output"));
            }
        }
    }

    @Test void normalizationIsExplicitAndClassicalCaseIsConfigurable() {
        var result = run("caesar", "ENCRYPT", "Đặng", Map.of("k", "0", "stripAccents", "true"));
        assertEquals("Dang", result.normalizedInput());
        assertEquals("Dang", result.result());
        assertFalse(result.warnings().isEmpty());
        assertEquals("KHOOR!", run("caesar", "ENCRYPT", "Hello!", Map.of("preserveCase", "false")).result());
        assertThrows(InvalidInput.class, () -> run("caesar", "ENCRYPT", "", Map.of("preserveCase", "invalid")));
    }

    @Test void raggedColumnsUseOriginalColumnLengths() {
        var options = Map.of("key", "3 1 2", "padding", "false");
        assertEquals("TKAAATC", run("transposition", "ENCRYPT", "ATTACKA", options).result());
        assertEquals("ATTACKA", run("transposition", "DECRYPT", "TKAAATC", options).result());
    }

    @Test void publicRsaKeyAndNonCoprimeMessageAreSupported() {
        var publicKey = Map.of("keySource", "public", "n", "3233", "e", "17");
        assertEquals("2790", run("rsa", "ENCRYPT", "65", publicKey).result());
        var primes = Map.of("p", "61", "q", "53", "e", "17");
        String ciphertext = run("rsa", "ENCRYPT", "61", primes).result();
        assertEquals("61", run("rsa", "DECRYPT", ciphertext, primes).result());
        assertThrows(InvalidInput.class, () -> run("rsa", "DECRYPT", "2790", publicKey));
    }
}
