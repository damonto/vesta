package vesta.offset;
import vesta.arithmetic.Arithmetic;
public final class Offset {
    private Offset() {}
    public static short apply(short left, short right) {
        return Arithmetic.history == null ? (short)(0x300 + left - right) : (short)0;
    }
}
