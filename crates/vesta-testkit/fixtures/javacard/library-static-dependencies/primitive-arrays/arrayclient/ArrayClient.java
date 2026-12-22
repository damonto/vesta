package vesta.arrayclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.arraybridge.ArrayBridge;

public final class ArrayClient extends Applet {
    private final short[] values = new short[1];

    public static void install(byte[] params, short off, byte len) {
        new ArrayClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        short[] result = ArrayBridge.increment(values);
        byte[] buffer = apdu.getBuffer();
        buffer[0] = (byte)(result == values ? 1 : 0);
        Util.setShort(buffer, (short)1, values[0]);
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}
