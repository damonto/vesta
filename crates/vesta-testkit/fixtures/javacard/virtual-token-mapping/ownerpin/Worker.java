package hidden.object;
import javacard.framework.OwnerPIN;
public final class Worker extends OwnerPIN {
    public Worker() { super((byte)3, (byte)1); }
    public byte getTriesRemaining() { return 41; }
    public short read() { return super.getTriesRemaining(); }
}
