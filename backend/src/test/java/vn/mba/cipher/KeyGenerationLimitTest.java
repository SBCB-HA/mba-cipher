package vn.mba.cipher;

import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import vn.mba.cipher.service.CryptoService;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class KeyGenerationLimitTest {
    @Test void rejectsConcurrentGenerationAndReleasesPermit() throws Exception {
        CryptoService service = mock(CryptoService.class);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch finish = new CountDownLatch(1);
        when(service.generateDhParameters()).thenAnswer(invocation -> {
            started.countDown();
            if (!finish.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Timed out");
            return Map.of("p", "23");
        });
        when(service.generateRsaKeys()).thenReturn(Map.of("publicKey", "test"));
        CryptoController controller = new CryptoController(service);
        try (var executor = Executors.newSingleThreadExecutor()) {
            var first = executor.submit(controller::dhKeys);
            try {
                assertTrue(started.await(5, TimeUnit.SECONDS));
                var rejected = controller.rsaKeys();
                assertEquals(429, rejected.getStatusCode().value());
                assertEquals("5", rejected.getHeaders().getFirst("Retry-After"));
            } finally {
                finish.countDown();
            }
            assertEquals(200, first.get(5, TimeUnit.SECONDS).getStatusCode().value());
            assertEquals(200, controller.rsaKeys().getStatusCode().value());
        }
    }

    @Test void releasesPermitWhenGenerationFails() {
        CryptoService service = mock(CryptoService.class);
        when(service.generateDhParameters()).thenThrow(new IllegalStateException());
        when(service.generateRsaKeys()).thenReturn(Map.of("publicKey", "test"));
        CryptoController controller = new CryptoController(service);
        assertThrows(IllegalStateException.class, controller::dhKeys);
        assertEquals(200, controller.rsaKeys().getStatusCode().value());
    }
}
