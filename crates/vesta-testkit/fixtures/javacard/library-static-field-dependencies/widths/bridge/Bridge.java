package vesta.valuebridge;

import vesta.basevalues.Values;

public final class Bridge {
    public static void set() {
        Values.enabled = true;
        Values.small = -3;
        Values.medium = (short)0x89ab;
        Values.wide = 0x89abcdef;
    }

    public static byte flag() {
        return Values.enabled ? (byte)1 : (byte)0;
    }

    public static byte small() {
        return Values.small;
    }

    public static short medium() {
        return Values.medium;
    }

    public static int wide() {
        return Values.wide;
    }
}
