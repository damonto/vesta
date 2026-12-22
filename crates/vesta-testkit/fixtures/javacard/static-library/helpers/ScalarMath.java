package vesta.math;

public final class ScalarMath {
    private ScalarMath() {}

    public static short difference(short left, short right) {
        return Helper.subtract(left, right);
    }

    public static short maximum(short left, short right) {
        return left > right ? left : right;
    }
}

final class Helper {
    private Helper() {}

    static short subtract(short left, short right) {
        return (short)(left - right);
    }
}
