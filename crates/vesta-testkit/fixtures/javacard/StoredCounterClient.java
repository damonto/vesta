package vesta.client;

import javacard.framework.*;
import vesta.demo.ExportedCounter;

public final class StoredCounterClient extends Applet {
    private ExportedCounter saved;

    public static void install(byte[] params, short offset, byte length) {
        new StoredCounterClient().register(params, (short)(offset + 1), params[offset]);
        short privileges = (short)(offset + 1 + params[offset]);
        short paramLength = (short)(privileges + 1 + params[privileges]);
        if (params[paramLength] == 9) {
            AID owner = JCSystem.lookupAID(params, (short)(paramLength + 1), (byte)7);
            ExportedCounter server = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(owner, (byte)5);
            JCSystem.beginTransaction();
            short count = server.add((short)1);
            byte outcome = params[(short)(paramLength + 9)];
            if (outcome == 2) JCSystem.abortTransaction();
            else JCSystem.commitTransaction();
            if (count != params[(short)(paramLength + 8)] || outcome == 1)
                ISOException.throwIt((short)0x6984);
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        byte ins = buf[ISO7816.OFFSET_INS];
        if (ins == 0x41) {
            if (saved == null) ISOException.throwIt((short)0x6a88);
            try {
                Util.setShort(buf, (short)0, saved.add(buf[ISO7816.OFFSET_P1]));
            } catch (SecurityException denied) {
                ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
            }
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        ExportedCounter next = null;
        if (ins == 0x40) {
            byte n = (byte)apdu.setIncomingAndReceive();
            AID server = new AID(buf, ISO7816.OFFSET_CDATA, n);
            next = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
            if (next == null) ISOException.throwIt((short)0x6a88);
        } else if (ins != 0x42) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        JCSystem.beginTransaction();
        saved = next;
        if (buf[ISO7816.OFFSET_P2] == 0) JCSystem.abortTransaction();
        else JCSystem.commitTransaction();
    }
}
