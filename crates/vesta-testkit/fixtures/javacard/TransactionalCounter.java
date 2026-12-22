package vesta.demo;
import javacard.framework.*;

public final class TransactionalCounter extends Applet implements ExportedCounter {
    private static short counter;
    private short calls;

    public static void install(byte[] data, short off, byte len) {
        new TransactionalCounter().register(data, (short)(off + 1), data[off]);
    }
    public short add(short delta) {
        calls++;
        counter += delta;
        return counter;
    }
    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return this;
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short)0, counter);
        Util.setShort(buffer, (short)2, calls);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
