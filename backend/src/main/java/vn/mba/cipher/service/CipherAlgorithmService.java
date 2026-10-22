package vn.mba.cipher.service;

import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;

public interface CipherAlgorithmService {
    String algorithm();
    CryptoResult execute(CryptoRequest request);
}
