package hidden.derived;
import hidden.base.Base;

public class Derived extends Base {
    public Derived(short count) { super(count); }
    public short read() { return (short)(super.read() + 1); }
}
