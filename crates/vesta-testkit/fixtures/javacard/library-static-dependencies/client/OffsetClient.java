package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import vesta.offset.Offset;

public final class OffsetClient extends Applet {
    private short saved;

    public static void install(byte[] params, short offset, byte length) {
        new OffsetClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                saved = Offset.apply(buffer[ISO7816.OFFSET_P1], buffer[ISO7816.OFFSET_P2]);
                break;
            case 0x41:
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
        }
        Util.setShort(buffer, (short)0, saved);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
