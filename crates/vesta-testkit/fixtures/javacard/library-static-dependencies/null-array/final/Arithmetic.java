package vesta.arithmetic;

public final class Arithmetic {
    private static final short[] history = null;
    private static final Object marker = null;
    private Arithmetic() {}

    public static short difference(short left, short right) {
        return history == null && marker == null ? (short)(left - right) : (short)0;
    }
}
