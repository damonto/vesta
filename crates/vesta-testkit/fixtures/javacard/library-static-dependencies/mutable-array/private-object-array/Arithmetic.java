package vesta.arithmetic;
public final class Arithmetic {
    private static Object[] state;
    private Arithmetic() {}
    public static short difference(short left, short right) {
        if (state == null) {
            state = new Object[1];
            state[0] = new short[1];
        }
        short[] value = (short[]) state[0];
        value[0] += (short)(left - right);
        return value[0];
    }
}
