package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.base.FieldBase;

public final class FieldClient extends Applet {
    private FieldBase record = new FieldBase((short)7);

    public static void install(byte[] b, short offset, byte len) {
        new FieldClient().register(b, (short)(offset + 1), b[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        record.tick++;
        Util.setShort(b, (short)0, record.initial);
        Util.setShort(b, (short)2, record.tick);
        Util.setShort(b, (short)4, record.advance());
        apdu.setOutgoingAndSend((short)0, (short)6);
    }
}
