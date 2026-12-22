package vesta.arithmetic;
public final class Arithmetic {
    private static short[] state;
    private Arithmetic() {}
    public static short difference(short left, short right) {
        if (state == null) state = new short[2];
        short old = state[0];
        state[0] = left;
        return (short)(old - right);
    }
}
