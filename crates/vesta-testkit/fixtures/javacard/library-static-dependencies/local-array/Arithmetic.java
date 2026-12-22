package vesta.arithmetic;

public final class Arithmetic {
    private Arithmetic() {}

    public static short difference(short left, short right) {
        short[] scratch = new short[2];
        scratch[0] = left;
        scratch[1] = right;
        return (short)(scratch[0] - scratch[1]);
    }
}
