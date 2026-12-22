package vesta.client;

import javacard.framework.*;
import vesta.base.FieldBase;

final class Child extends FieldBase {
    short update(Child peer, short amount) {
        shared += amount;
        return peer.shared;
    }
    short inspect(FieldBase base) { return base.visible; }
}

public final class FieldClient extends Applet {
    private Child child;
    private FieldBase base;
    private Child peer;

    private FieldClient() {
        child = new Child();
        peer = new Child();
        base = new FieldBase();
    }

    public static void install(byte[] b, short o, byte l) { new FieldClient().register(b, (short)(o + 1), b[o]); }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        base.visible = b[2];
        Child receiver = b[3] == 0 ? child : peer;
        short result = (short)(receiver.update(child, b[2]) + child.inspect(base));
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
