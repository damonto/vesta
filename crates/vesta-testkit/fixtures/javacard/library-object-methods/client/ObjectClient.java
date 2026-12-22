package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import vesta.base.ObjectOps;

final class LocalOps extends ObjectOps {
    public Object first(Object[] targets) {
        return super.first(targets);
    }
}

public final class ObjectClient extends Applet {
    private Object[] values = new Object[1];
    private ObjectOps ops = new LocalOps();

    public static void install(byte[] params, short off, byte len) {
        new ObjectClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (apdu.getBuffer()[1] == 0x40) {
            if (ObjectOps.replace(values, this) != values)
                ISOException.throwIt((short)0x6f01);
        } else if (apdu.getBuffer()[1] == 0x45) {
            values = ObjectOps.create((short)2);
            if (values.length != 2 || values[1] != null)
                ISOException.throwIt((short)0x6f05);
            ObjectOps.replace(values, this);
        } else if (apdu.getBuffer()[1] == 0x41) {
            ObjectOps.replace(values, null);
        } else if (apdu.getBuffer()[1] == 0x43) {
            LocalOps[] typed = new LocalOps[1];
            try {
                ObjectOps.replace(typed, this);
                ISOException.throwIt((short)0x6f02);
            } catch (ArrayStoreException expected) {
                if (typed[0] != null) ISOException.throwIt((short)0x6f03);
            }
        } else if (apdu.getBuffer()[1] == 0x44) {
            try {
                ObjectOps.replace(values, apdu.getBuffer());
                ISOException.throwIt((short)0x6f04);
            } catch (SecurityException expected) {
                // A global APDU buffer cannot be retained in a persistent object array.
            }
        }
        apdu.getBuffer()[0] = ops.first(values) == this ? (byte)1 : (byte)0;
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
