package vesta.arraybridge;

import vesta.arraybase.ArrayBase;

public final class ArrayBridge {
    private ArrayBridge() {}

    public static short[] increment(short[] values) {
        return ArrayBase.increment(values);
    }
}
