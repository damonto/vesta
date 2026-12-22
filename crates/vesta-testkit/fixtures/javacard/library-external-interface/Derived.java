package hidden.base;
public final class Derived extends Base implements hidden.api.Value {
    public Derived(short count) { super(count); }
    public short read() { return (short)(super.read() + 1); }
}
