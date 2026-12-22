package vesta.base;

public final class ArrayOps {
    private ArrayOps() {}

    public static boolean[] toggle(boolean[] a) {
        a[0] = !a[0];
        return a;
    }

    public static byte[] increment(byte[] a) {
        a[0]++;
        return a;
    }

    public static short[] increment(short[] a) {
        a[0]++;
        return a;
    }

    public static int[] increment(int[] a) {
        a[0]++;
        return a;
    }
}
