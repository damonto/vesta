package vesta.base;

public class FieldBase {
    public final short initial;
    public short tick;
    private short count;
    short delta;

    public FieldBase(short seed) {
        initial = seed;
        count = seed;
        delta = 3;
    }

    public short advance() {
        count = (short)(count + delta);
        return count;
    }
}
