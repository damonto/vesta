package hidden.base;
public class Base {
    public short upper;
    protected Base(short initial) { upper = initial; }
    public short read() { return upper; }
    public short inherited() { return upper; }
}
