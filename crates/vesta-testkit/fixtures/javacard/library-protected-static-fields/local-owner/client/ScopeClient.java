package vesta.scopeclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.scopecheck.Facade;

public final class ScopeClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new ScopeClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Util.setShort(apdu.getBuffer(), (short)0, Facade.increment());
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
