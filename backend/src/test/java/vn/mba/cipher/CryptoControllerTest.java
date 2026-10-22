package vn.mba.cipher;

import vn.mba.cipher.service.impl.CryptoServiceImpl;
import vn.mba.cipher.service.impl.CaesarServiceImpl;
import vn.mba.cipher.service.impl.VigenereServiceImpl;
import vn.mba.cipher.service.impl.PlayfairServiceImpl;
import vn.mba.cipher.service.impl.AffineServiceImpl;
import vn.mba.cipher.service.impl.TranspositionServiceImpl;
import vn.mba.cipher.service.impl.HillServiceImpl;
import vn.mba.cipher.service.impl.DesServiceImpl;
import vn.mba.cipher.service.impl.RsaServiceImpl;
import vn.mba.cipher.service.impl.DiffieHellmanServiceImpl;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(CryptoController.class)
@Import({CryptoServiceImpl.class, CaesarServiceImpl.class, VigenereServiceImpl.class, PlayfairServiceImpl.class, AffineServiceImpl.class, TranspositionServiceImpl.class, HillServiceImpl.class, DesServiceImpl.class, RsaServiceImpl.class, DiffieHellmanServiceImpl.class})
class CryptoControllerTest {
    @Autowired MockMvc mvc;
    @Test void health()throws Exception{mvc.perform(get("/api/health")).andExpect(status().isOk()).andExpect(jsonPath("$.application").value("M.B.A"));}
    @Test void knownVectorThroughHttp()throws Exception{mvc.perform(post("/api/crypto/caesar").contentType("application/json").content("{\"operation\":\"ENCRYPT\",\"input\":\"ABC\",\"options\":{\"k\":\"3\"}}" )).andExpect(status().isOk()).andExpect(jsonPath("$.result").value("DEF"));}
    @Test void validationErrorsAre400()throws Exception{
        for(String body:new String[]{"{}","{bad json}","{\"operation\":\"ENCRYPT\",\"input\":\"A\",\"options\":{\"k\":null}}","{\"operation\":\"ENCRYPT\",\"input\":\"A\",\"options\":{\"k\":\"bad\"}}"})
            mvc.perform(post("/api/crypto/caesar").contentType("application/json").content(body)).andExpect(status().isBadRequest()).andExpect(jsonPath("$.message").isString());
    }
}


