package hidden.derived;
import hidden.base.Base;

public class Derived extends Base {
    public Derived(short count) { super(count); }
    public short alternate() { return 31; }
    public short read() { return 42; }
}
