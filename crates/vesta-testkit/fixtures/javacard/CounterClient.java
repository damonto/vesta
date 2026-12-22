package vesta.client;

import javacard.framework.*;
import vesta.demo.ExportedCounter;

public final class CounterClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new CounterClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        byte len = (byte)apdu.setIncomingAndReceive();
        AID server = new AID(buf, ISO7816.OFFSET_CDATA, len);
        Shareable target = JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
        if (!(target instanceof ExportedCounter)) ISOException.throwIt((short)0x6a88);
        JCSystem.beginTransaction();
        short count = ((ExportedCounter)target).add(buf[ISO7816.OFFSET_P1]);
        if (buf[ISO7816.OFFSET_P2] == 0) JCSystem.abortTransaction();
        else JCSystem.commitTransaction();
        Util.setShort(buf, (short)0, count);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
