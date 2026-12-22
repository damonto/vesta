package vesta.client;
import javacard.framework.*;
import vesta.demo.ExportedCounter;

public final class TransactionalCounterClient extends Applet {
    public static void install(byte[] data, short off, byte len) {
        new TransactionalCounterClient().register(data, (short)(off + 1), data[off]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte len = (byte)apdu.setIncomingAndReceive();
        AID aid = JCSystem.lookupAID(buffer, apdu.getOffsetCdata(), len);
        ExportedCounter server = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(aid, (byte)1);
        JCSystem.beginTransaction();
        short value = server.add((short)9);
        Util.setShort(buffer, (short)0, value);
        apdu.setOutgoingNoChaining();
        apdu.setOutgoingLength((short)2);
        try {
            apdu.sendBytes((short)0, (short)2);
            JCSystem.commitTransaction();
        } catch (APDUException e) {
            JCSystem.abortTransaction();
        }
    }
}
