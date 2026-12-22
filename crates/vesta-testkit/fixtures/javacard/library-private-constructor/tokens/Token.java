package vesta.tokens;

public final class Token {
    private Token() {}

    public static Token[] allocate(short length) {
        return new Token[length];
    }
}
