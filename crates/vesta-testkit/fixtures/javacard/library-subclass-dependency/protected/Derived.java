package hidden.derived;
import hidden.base.Base;
public class Derived extends Base {
    public Derived(short value) { super(value); }
    public short read() {
        adjustment = increase((short)0);
        return (short)(count + extra());
    }
}
