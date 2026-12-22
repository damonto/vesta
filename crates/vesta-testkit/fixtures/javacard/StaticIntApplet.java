package vesta.demo;

import javacard.framework.*;

public final class StaticIntApplet extends Applet {
    private static int value = 0x80010002;
    private static int previous;

    public static void install(byte[] data, short offset, byte length) {
        new StaticIntApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            Util.setShort(buffer, (short)0, (short)(value >> 16));
            Util.setShort(buffer, (short)2, (short)value);
            Util.setShort(buffer, (short)4, (short)(previous >> 16));
            Util.setShort(buffer, (short)6, (short)previous);
            apdu.setOutgoingAndSend((short)0, (short)8);
            break;
        case 0x41:
            JCSystem.beginTransaction();
            previous = value;
            value = (value << 16) | (value >>> 16);
            if (buffer[ISO7816.OFFSET_P1] == 0) JCSystem.commitTransaction();
            else JCSystem.abortTransaction();
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
