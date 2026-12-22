package hidden.base;
public class Base {
    protected static short adjustment;
    protected short count;
    public Base(short value) { count = value; }
    public short read() { return count; }
    protected short extra() { return adjustment; }
    protected static short increase(short value) { return (short)(value + 1); }
}
