package vesta.wideclient;

import javacard.framework.*;
import vesta.wide.WideCounter;

public final class WideCounterClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new WideCounterClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        byte length = (byte)apdu.setIncomingAndReceive();
        AID server = new AID(buf, ISO7816.OFFSET_CDATA, length);
        WideCounter counter = (WideCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
        JCSystem.beginTransaction();
        int value = counter.add(0x10003, buf[ISO7816.OFFSET_P1], 0x20007);
        if (buf[ISO7816.OFFSET_P2] == 0) JCSystem.abortTransaction();
        else JCSystem.commitTransaction();
        Util.setShort(buf, (short)0, (short)(value >>> 16));
        Util.setShort(buf, (short)2, (short)value);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
