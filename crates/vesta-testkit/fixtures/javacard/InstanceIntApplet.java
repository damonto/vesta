package vesta.demo;

import javacard.framework.*;

public final class InstanceIntApplet extends Applet {
    private int value = 0x80010002;
    private int previous;

    public static void install(byte[] data, short offset, byte length) {
        new InstanceIntApplet().register(data, (short)(offset + 1), data[offset]);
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
        case 0x42:
            switch (value) {
            case 0x80010002: buffer[0] = 1; break;
            case 0x80010003: buffer[0] = 2; break;
            case 0x80010004: buffer[0] = 3; break;
            case 0x80010005: buffer[0] = 4; break;
            default: buffer[0] = 5;
            }
            switch (value) {
            case 0x80010002: buffer[1] = 6; break;
            case 0x00028001: buffer[1] = 7; break;
            case 0x7fffffff: buffer[1] = 8; break;
            default: buffer[1] = 9;
            }
            apdu.setOutgoingAndSend((short)0, (short)2);
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
