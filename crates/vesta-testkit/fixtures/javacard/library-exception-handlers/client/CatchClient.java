package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import vesta.base.Catcher;

public final class CatchClient extends Applet {
    public static void install(byte[] params, short off, byte len) {
        new CatchClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        buf[0] = (byte)Catcher.divide(buf[2]);
        buf[1] = (byte)Catcher.read(null);
        buf[2] = (byte)Catcher.read(new short[0]);
        try {
            buf[3] = (byte)Catcher.relay((short)0);
        } catch (ArithmeticException e) {
            buf[3] = 1;
        }
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
