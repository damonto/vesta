package vesta.wide;

import javacard.framework.*;
import javacardx.framework.util.intx.JCint;

public final class WideCounterServer extends Applet implements WideCounter {
    private final byte[] prefix = { 0, 1, 0, 0 };
    private int value;

    public static void install(byte[] params, short offset, byte length) {
        new WideCounterServer().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return parameter == 5 ? this : null;
    }

    public int add(int first, short middle, int last) {
        int high = JCint.getInt(prefix, (short)0);
        if (high != JCint.makeInt((short)1, (short)0)
                || high != JCint.makeInt((byte)0, (byte)1, (byte)0, (byte)0)) {
            ISOException.throwIt((short)0x6f01);
        }
        value += first + middle + last;
        return value;
    }

    public void process(APDU apdu) {}
}
