package vn.mba.cipher.service.impl;

import org.springframework.stereotype.Service;
import vn.mba.cipher.CryptoRequest;
import vn.mba.cipher.CryptoResult;
import vn.mba.cipher.InvalidInput;
import vn.mba.cipher.service.*;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class CryptoServiceImpl implements CryptoService {
    private final Map<String,CipherAlgorithmService> algorithms;
    private final RsaService rsa;
    private final DiffieHellmanService diffieHellman;
    public CryptoServiceImpl(List<CipherAlgorithmService> services,RsaService rsa,DiffieHellmanService diffieHellman) {
        this.algorithms=services.stream().collect(Collectors.toUnmodifiableMap(CipherAlgorithmService::algorithm,Function.identity()));
        this.rsa=rsa; this.diffieHellman=diffieHellman;
    }
    @Override public CryptoResult execute(String algorithm,CryptoRequest request) {
        CipherAlgorithmService service=algorithms.get(algorithm.toLowerCase(Locale.ROOT));
        if(service==null)throw new InvalidInput("algorithm","Thuật toán không tồn tại.");
        return service.execute(request);
    }
    @Override public Map<String,String> generateRsaKeys(){return rsa.generateRsaKeys();}
    @Override public Map<String,String> generateDhParameters(){return diffieHellman.generateDhParameters();}
}
