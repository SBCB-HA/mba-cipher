package vn.mba.cipher;

import java.util.List;
import vn.mba.cipher.service.CipherAlgorithmService;
import vn.mba.cipher.service.CryptoService;
import vn.mba.cipher.service.impl.*;

final class TestCryptoServices {
    private TestCryptoServices() {}
    static CryptoService create() {
        CaesarServiceImpl caesar=new CaesarServiceImpl();
        RsaServiceImpl rsa=new RsaServiceImpl();
        DiffieHellmanServiceImpl dh=new DiffieHellmanServiceImpl(caesar);
        List<CipherAlgorithmService> algorithms=List.of(caesar,new VigenereServiceImpl(),new PlayfairServiceImpl(),new AffineServiceImpl(),new TranspositionServiceImpl(),new HillServiceImpl(),new DesServiceImpl(),rsa,dh);
        return new CryptoServiceImpl(algorithms,rsa,dh);
    }
}
