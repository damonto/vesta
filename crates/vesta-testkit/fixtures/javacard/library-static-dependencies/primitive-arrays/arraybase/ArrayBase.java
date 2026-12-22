package vesta.arraybase;

public final class ArrayBase {
    private ArrayBase() {}

    public static short[] increment(short[] values) {
        values[0]++;
        return values;
    }
}
