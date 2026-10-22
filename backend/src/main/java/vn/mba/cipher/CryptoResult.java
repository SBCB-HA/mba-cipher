package vn.mba.cipher;

import java.util.List;
import java.util.Map;

public record CryptoResult(String algorithm, String operation, String result,
                           String normalizedInput, List<Map<String, String>> steps,
                           Map<String, Object> details, List<String> warnings) {}
