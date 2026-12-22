package vesta.base;

public final class Catcher {
    private Catcher() {}

    public static short divide(short divisor) {
        try {
            return (short)(42 / divisor);
        } catch (ArithmeticException e) {
            return -7;
        }
    }

    public static short read(short[] input) {
        try {
            return input[0];
        } catch (NullPointerException e) {
            return -3;
        } catch (ArrayIndexOutOfBoundsException e) {
            return -4;
        }
    }

    public static short relay(short divisor) {
        try {
            return (short)(18 / divisor);
        } catch (ArithmeticException e) {
            throw e;
        }
    }
}
