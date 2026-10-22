package vn.mba.cipher;

import java.util.Map;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CryptoRequest(@NotNull @Size(max=32) String operation,
                            @NotNull @Size(max=100000) String input,
                            @NotNull @Size(max=24) Map<String, String> options) {}
