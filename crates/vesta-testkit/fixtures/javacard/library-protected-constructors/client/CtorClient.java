package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.base.Record;

final class Child extends Record {
    Child() { super(); }
    Child(short value) { super(value); }
}

public final class CtorClient extends Applet {
    private final Child empty;
    private final Child valued;

    private CtorClient() {
        empty = new Child();
        valued = new Child((short)37);
    }

    public static void install(byte[] params, short offset, byte length) {
        new CtorClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        valued.total += buffer[2];
        Util.setShort(buffer, (short)0, empty.total);
        Util.setShort(buffer, (short)2, valued.total);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
