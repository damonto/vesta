package vesta.demo;

import javacard.framework.*;

interface ArrayItem { short value(); }

final class ArrayItemImpl implements ArrayItem {
    public short value() { return 37; }
}

public final class TypedArraysApplet extends Applet {
    private AID[] identities;
    private Object[] alias;
    private ArrayItem[] items;

    private TypedArraysApplet() {
        identities = new AID[1];
        alias = identities;
        items = new ArrayItemImpl[1];
    }

    public static void install(byte[] params, short offset, byte length) {
        new TypedArraysApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            identities[0] = JCSystem.getAID();
        } else if (buffer[ISO7816.OFFSET_INS] == 0x42) {
            try {
                alias[0] = this;
                ISOException.throwIt((short)0x6f01);
            } catch (ArrayStoreException expected) {
                ISOException.throwIt((short)0x6103);
            }
        } else if (buffer[ISO7816.OFFSET_INS] == 0x43) {
            items[0] = new ArrayItemImpl();
        } else if (buffer[ISO7816.OFFSET_INS] == 0x44) {
            buffer[0] = (byte)(items instanceof ArrayItemImpl[] ? 1 : 0);
            buffer[1] = (byte)items[0].value();
            apdu.setOutgoingAndSend((short)0, (short)2);
        } else {
            AID[] cast = (AID[])alias;
            buffer[0] = (byte)(cast == identities && alias instanceof AID[] ? 1 : 0);
            buffer[1] = (byte)(cast[0] == JCSystem.getAID() ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)2);
        }
    }
}
