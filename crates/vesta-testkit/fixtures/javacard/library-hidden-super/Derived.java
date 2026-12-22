package hidden.base;
public final class Derived extends Base implements Value {
    public Derived(short count) { super(count); }
    public short read() { return (short)(super.inherited() + 1); }
}
