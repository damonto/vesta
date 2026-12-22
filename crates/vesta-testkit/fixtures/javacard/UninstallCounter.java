package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.AppletEvent;

// All field and callback types are recoverable from a stripped compact CAP.
public final class UninstallCounter extends Applet implements AppletEvent {
    private static byte calls;

    public static void install(byte[] params, short offset, byte length) {
        new UninstallCounter().register(params, (short)(offset + 1), params[offset]);
    }

    public void uninstall() {
        calls++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        apdu.getBuffer()[0] = calls;
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
