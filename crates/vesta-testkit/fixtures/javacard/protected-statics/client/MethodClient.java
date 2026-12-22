package vesta.client;

import javacard.framework.*;
import vesta.base.Base;

class Child extends Base {
    short scale(short n) { return Base.twice(n); }
}

public final class MethodClient extends Applet {
    private Child child = new Child();

    public static void install(byte[] b, short o, byte n) {
        new MethodClient().register(b, (short)(o + 1), b[o]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n = b[2];
        Util.setShort(b, (short)0, (short)(child.scale(n) + Base.identity(n)));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
