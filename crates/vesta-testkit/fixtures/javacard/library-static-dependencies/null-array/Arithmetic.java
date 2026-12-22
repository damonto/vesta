package vesta.arithmetic;

public final class Arithmetic {
    private static short[] history;
    private Arithmetic() {}

    public static short difference(short left, short right) {
        return history == null ? (short)(left - right) : (short)0;
    }
}
