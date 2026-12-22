package vesta.bridgeclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import vesta.fieldbridge.Bridge;

public final class BridgeClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new BridgeClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x40) {
            Bridge.next();
        } else if (buffer[1] == 0x42) {
            JCSystem.beginTransaction();
            Bridge.next();
            JCSystem.abortTransaction();
        }
        Util.setShort(buffer, (short)0, Bridge.current());
        Util.setShort(buffer, (short)2, Bridge.calls());
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
