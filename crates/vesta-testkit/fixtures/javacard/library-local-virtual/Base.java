package hidden.base;
public class Base {
    private final short count;

    public Base(short count) { this.count = count; }
    public short value() { return count; }
    public short read() { return value(); }
}
