package hidden.base;
public class Base {
    private final short count;

    public Base(short count) { this.count = count; }
    public short alternate() { return 12; }
    public short read() { return count; }
}
