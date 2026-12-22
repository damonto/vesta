package hidden.object;
import javacard.framework.CardException;
public final class Worker extends CardException {
    public Worker() { super((short)9); }
    public short getReason() { return 41; }
    public short read() { return super.getReason(); }
}
