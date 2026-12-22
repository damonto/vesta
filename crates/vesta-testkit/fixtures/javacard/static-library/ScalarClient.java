package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import vesta.math.ScalarMath;

public final class ScalarClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new ScalarClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        short left = buffer[ISO7816.OFFSET_P1];
        short right = buffer[ISO7816.OFFSET_P2];
        short value;
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                value = ScalarMath.difference(left, right);
                break;
            case 0x41:
                value = ScalarMath.maximum(left, right);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
        }
        Util.setShort(buffer, (short)0, value);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
