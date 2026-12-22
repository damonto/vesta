package vesta.client;

import javacard.framework.*;
import vesta.base.Base;

class Child extends Base {
    short dispatch(Child other, short n) { return other.value(n); }
    short inspect(Base other, short n) { return other.identity(n); }
}

final class Derived extends Child {
    protected short value(short n) { return (short)(super.value(n) + 2); }
}

public final class MethodClient extends Applet {
    private Child plain = new Child();
    private Child derived = new Derived();
    private Base base = new Base();

    public static void install(byte[] b, short o, byte n) {
        new MethodClient().register();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short n = b[2];
        short result = (short)(plain.dispatch(b[3] == 0 ? plain : derived, n)
            + plain.inspect(base, n) + base.identity(n));
        Util.setShort(b, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
