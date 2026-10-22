package vn.mba.cipher.service;

import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import java.util.Map;

/** API dùng bởi controller; điều phối tới service riêng của từng thuật toán. */
public interface CryptoService {
    CryptoResult execute(String algorithm, CryptoRequest request);
    Map<String, String> generateRsaKeys();
    Map<String, String> generateDhParameters();
}
