package vesta.math;

public final class ScalarMath {
    private static short count = 0x1234;
    private static int total = 0x01020304;

    ScalarMath() {}

    public static short count() { return count; }
    public static int total() { return total; }

    public static void increment(short delta) {
        count += delta;
        total += 0x00010001;
    }
}
