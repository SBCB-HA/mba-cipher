package vn.mba.cipher;

import vn.mba.cipher.service.CryptoService;

import jakarta.validation.Valid;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class CryptoController {
    private final CryptoService service;
    private final Semaphore keyGeneration = new Semaphore(1);
    public CryptoController(CryptoService service) { this.service=service; }
    @GetMapping("/health") public Map<String,String> health() { return Map.of("status","ok","application","M.B.A"); }
    @PostMapping("/crypto/{algorithm}")
    public CryptoResult execute(@PathVariable String algorithm,@Valid @RequestBody CryptoRequest request) {
        return service.execute(algorithm,request);
    }
    @PostMapping("/keys/rsa") public ResponseEntity<?> rsaKeys() { return generateKeys(service::generateRsaKeys); }
    @PostMapping("/keys/dh") public ResponseEntity<?> dhKeys() { return generateKeys(service::generateDhParameters); }
    private ResponseEntity<?> generateKeys(Supplier<Map<String,String>> generate) {
        if (!keyGeneration.tryAcquire()) {
            return ResponseEntity.status(429).header("Retry-After", "5")
                    .body(Map.of("field", "request", "message", "Máy chủ đang sinh khóa; vui lòng thử lại sau."));
        }
        try { return ResponseEntity.ok(generate.get()); }
        finally { keyGeneration.release(); }
    }
    @ExceptionHandler(InvalidInput.class)
    public ResponseEntity<?> invalid(InvalidInput e) { return ResponseEntity.badRequest().body(Map.of("message",e.getMessage(),"field",e.field)); }
    @ExceptionHandler({MethodArgumentNotValidException.class,HttpMessageNotReadableException.class})
    public ResponseEntity<?> malformed(Exception e) { return ResponseEntity.badRequest().body(Map.of("message","Dữ liệu gửi lên không hợp lệ hoặc vượt giới hạn 100.000 ký tự.","field","request")); }
}
