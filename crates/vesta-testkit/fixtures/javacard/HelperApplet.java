package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

final class Counter {
    private static short saved = (short)0x1234;

    private Counter() {}

    static short read() {
        return saved;
    }

    static void store(short value) {
        saved = value;
    }
}

public final class HelperApplet extends Applet {
    public static void install(byte[] parameters, short offset, byte length) {
        new HelperApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        if (ins == 0x40) {
            Util.setShort(buffer, (short)0, Counter.read());
            apdu.setOutgoingAndSend((short)0, (short)2);
        } else if (ins == 0x41 || ins == 0x42) {
            JCSystem.beginTransaction();
            Counter.store(Util.getShort(buffer, ISO7816.OFFSET_P1));
            if (ins == 0x41) JCSystem.commitTransaction();
            else JCSystem.abortTransaction();
        } else {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
