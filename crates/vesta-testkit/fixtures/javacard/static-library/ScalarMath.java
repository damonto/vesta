package vesta.math;

public final class ScalarMath {
    private ScalarMath() {}

    public static short difference(short left, short right) {
        return (short)(left - right);
    }

    public static short maximum(short left, short right) {
        return left > right ? left : right;
    }
}
