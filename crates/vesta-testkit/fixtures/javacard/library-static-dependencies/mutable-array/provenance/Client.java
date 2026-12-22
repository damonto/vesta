package vesta.client;

import javacard.framework.*;
import vesta.arithmetic.Arithmetic;

public final class Client extends Applet {
    private static short[] temporary;
    private short marker = 1;

    public static void install(byte[] b, short off, byte len) {
        new Client().register(b, (short)(off + 1), b[off]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            temporary = new short[1];
            temporary[0] = b[ISO7816.OFFSET_P1];
            break;
        case 0x41:
            Arithmetic.state = temporary;
            temporary = null;
            break;
        }
        Util.setShort(b, (short)0, Arithmetic.state == null ? (short)0 : Arithmetic.state[0]);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
