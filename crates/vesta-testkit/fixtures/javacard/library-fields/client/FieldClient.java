package vesta.client;

import javacard.framework.*;
import vesta.base.FieldBase;

final class Child extends FieldBase {
    short local;
}

public final class FieldClient extends Applet {
    private FieldBase base;
    private Child child;

    private FieldClient() {
        base = new FieldBase();
        child = new Child();
    }

    public static void install(byte[] b, short o, byte l) {
        new FieldClient().register(b, (short)(o + 1), b[o]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        FieldBase r = b[3] == 0 ? base : child;
        if (b[2] != 0) {
            r.setWord((short)(b[2] * 7));
            r.small = (byte)-b[2];
            r.wide = b[2] << 16;
            r.enabled = true;
            child.local = 123;
        }
        short result = (short)(r.readWord() + r.small + (short)(r.wide >> 16));
        if (r.enabled) result += child.local;
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
