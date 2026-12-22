package vesta.math;

public final class ScalarMath {
    private ScalarMath() {}

    public static short difference(short left, short right) {
        return subtract(left, right);
    }

    private static short subtract(short left, short right) {
        return (short)(left - right);
    }

    public static short maximum(short left, short right) {
        return choose(left, right, difference(left, right));
    }

    private static short choose(short left, short right, short delta) {
        return delta >= 0 ? left : right;
    }
}
