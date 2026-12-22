package hidden.derived;
import hidden.base.Base;

public class Derived extends Base {
    public byte lower;
    public Derived(short initial, byte delta) {
        super(initial);
        lower = delta;
    }
    public short read() { return (short)(super.read() + lower); }
}
