package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import vesta.math.ScalarMath;

public final class ScalarClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new ScalarClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                Util.setShort(buffer, (short)0, ScalarMath.count);
                Util.setShort(buffer, (short)2, (short)(ScalarMath.total >>> 16));
                Util.setShort(buffer, (short)4, (short)ScalarMath.total);
                apdu.setOutgoingAndSend((short)0, (short)6);
                return;
            case 0x41:
                JCSystem.beginTransaction();
                ScalarMath.count += buffer[ISO7816.OFFSET_P1];
                ScalarMath.total += 0x00010001;
                if (buffer[ISO7816.OFFSET_P2] == 0) {
                    JCSystem.commitTransaction();
                } else {
                    JCSystem.abortTransaction();
                }
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
