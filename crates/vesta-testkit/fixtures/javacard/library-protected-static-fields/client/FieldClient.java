package vesta.fieldclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.fieldprobe.FieldBase;

final class Child extends FieldBase {
    static short increment() {
        return ++FieldBase.counter;
    }
}

public final class FieldClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new FieldClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short)0, Child.increment());
        Util.setShort(buffer, (short)2, FieldBase.read());
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
