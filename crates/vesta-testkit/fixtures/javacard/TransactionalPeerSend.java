package vesta.demo;

import javacard.framework.*;

public final class TransactionalPeerSend extends Applet implements Shareable {
    private short result;

    public static void install(byte[] data, short off, byte len) {
        new TransactionalPeerSend().register(data, (short)(off + 1), data[off]);
    }

    public Shareable getShareableInterfaceObject(AID previous, byte parameter) {
        APDU current = APDU.getCurrentAPDU();
        result = 2;
        current.setOutgoingNoChaining();
        current.setOutgoingLength((short)3);
        try {
            current.sendBytes((short)0, (short)3);
            result = 1;
        } catch (APDUException interrupted) {
            result = interrupted.getReason();
        }
        return this;
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] b = command.getBuffer();
        if (b[1] == 0x40) {
            byte n = (byte)command.setIncomingAndReceive();
            AID server = JCSystem.lookupAID(b, command.getOffsetCdata(), n);
            JCSystem.beginTransaction();
            if (JCSystem.getAppletShareableInterfaceObject(server, (byte)1) == null)
                ISOException.throwIt((short)0x6a80);
            JCSystem.commitTransaction();
        } else {
            Util.setShort(b, (short)0, result);
            command.setOutgoingAndSend((short)0, (short)2);
        }
    }
}
