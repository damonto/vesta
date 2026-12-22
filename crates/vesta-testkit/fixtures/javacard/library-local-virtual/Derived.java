package hidden.base;
public final class Derived extends Base implements Value {
    public Derived(short count) { super(count); }
    public short value() { return (short)(super.value() + 1); }
    public short read() { return (short)(super.read() + 1); }
}
