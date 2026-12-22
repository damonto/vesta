package vesta.client;

import javacard.framework.*;
import vesta.base.Record;

final class Child extends Record {
    Child(short value) { super(value, -5); }
}

public final class CtorClient extends Applet {
    private Record direct;
    private Child child;

    private CtorClient() {
        direct = new Record();
        child = new Child((short)37);
    }

    public static void install(byte[] b, short o, byte l) { new CtorClient().register(b, (short)(o + 1), b[o]); }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[2] != 0) direct.total += b[2];
        Util.setShort(b, (short)0, direct.total);
        Util.setShort(b, (short)2, child.total);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
