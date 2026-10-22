package vn.mba.cipher;

public class InvalidInput extends RuntimeException {
    public final String field;
    public InvalidInput(String field, String message) { super(message); this.field=field; }
}
