package vesta.client;

import javacard.framework.*;
import vesta.base.Base;

final class Child extends Base {
    public short value(short x) { return (short)(super.value(x) + 2); }
}

final class Inherited extends Base {}

public final class InheritanceApplet extends Applet {
    private Base receiver;

    private InheritanceApplet() { receiver = new Child(); }

    public static void install(byte[] b, short o, byte l) {
        new InheritanceApplet().register(b, (short)(o + 1), b[o]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[3] == 4) receiver = new Child();
        Base r = receiver;
        if (b[3] == 1) r = new Base();
        if (b[3] == 2) r = new Inherited();
        if (b[3] == 3) r = null;
        short result;
        try {
            result = r.value(b[2]);
        } catch (NullPointerException e) {
            result = (short)0x1234;
        }
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
