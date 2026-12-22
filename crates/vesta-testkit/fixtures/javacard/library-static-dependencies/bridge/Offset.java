package vesta.offset;

import vesta.arithmetic.Arithmetic;

public final class Offset {
    private Offset() {}

    public static short apply(short left, short right) {
        return (short)(0x300 + Arithmetic.difference(left, right));
    }
}
