package vesta.demo;

import javacard.framework.*;

public final class ObjectFields extends Applet {
    private Object saved;
    private byte[] alias;
    private Object marker;
    private Object markerAlias;
    private ObjectFields self;

    public static void install(byte[] params, short offset, byte len) {
        new ObjectFields().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            saved = new byte[1];
            alias = new byte[1];
            alias[0] = buffer[ISO7816.OFFSET_P1];
            saved = alias;
            return;
        case 0x41:
            if (alias == null || saved != alias) ISOException.throwIt((short)0x6984);
            buffer[0] = ((byte[])saved)[0];
            break;
        case 0x42:
            JCSystem.beginTransaction();
            saved = this;
            alias[0] = 0;
            JCSystem.abortTransaction();
            return;
        case 0x43:
            try {
                saved = apdu;
            } catch (SecurityException e) {
                buffer[0] = 1;
                break;
            }
            ISOException.throwIt((short)0x6984);
            return;
        case 0x44:
            alias = null;
            return;
        case 0x45:
            buffer[0] = ((byte[])saved)[0];
            break;
        case 0x46:
            self = this;
            marker = new Object();
            markerAlias = marker;
            return;
        case 0x47:
            if (marker == null || marker != markerAlias || marker == self ||
                self != this || self.marker != markerAlias || !marker.equals(markerAlias) || marker.equals(new Object()))
                ISOException.throwIt((short)0x6984);
            buffer[0] = 2;
            break;
        case 0x48:
            JCSystem.beginTransaction();
            Object temporary = new Object();
            marker = temporary;
            JCSystem.abortTransaction();
            if (temporary != null || marker != markerAlias)
                ISOException.throwIt((short)0x6984);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
