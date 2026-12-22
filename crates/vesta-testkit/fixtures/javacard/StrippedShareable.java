package vesta.demo;

import javacard.framework.*;

public final class StrippedShareable extends Applet implements Shareable {
    public static void install(byte[] params, short offset, byte length) {
        new StrippedShareable().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return parameter == 7 ? this : null;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Shareable result = JCSystem.getAppletShareableInterfaceObject(
            JCSystem.getAID(), buffer[ISO7816.OFFSET_P1]);
        buffer[0] = (byte)(result == this ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
