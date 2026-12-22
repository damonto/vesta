package vesta.demo;

import javacard.framework.*;

final class PromotionNote {
    short marker;
}

public final class TransactionalPromotion extends Applet implements ExportedCounter {
    private static Object[] shared;
    private short plain;
    private final PromotionNote note = new PromotionNote();
    private final short[] values = new short[1];

    public static void install(byte[] data, short offset, byte length) {
        if (shared == null) shared = new Object[2];
        new TransactionalPromotion().register(data, (short)(offset + 1), data[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return this;
    }

    public short add(short command) {
        if (command == 1) {
            plain++;
            note.marker++;
        } else {
            shared[0] = values;
            shared[1] = note;
        }
        return plain;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        if (data[1] == 0x40) {
            byte length = (byte)apdu.setIncomingAndReceive();
            AID server = JCSystem.lookupAID(data, apdu.getOffsetCdata(), length);
            ExportedCounter peer = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)1);
            peer.add((short)1);
            JCSystem.beginTransaction();
            peer.add((short)2);
            apdu.setOutgoingNoChaining();
            apdu.setOutgoingLength((short)2);
            apdu.sendBytes((short)0, (short)2);
            JCSystem.commitTransaction();
        } else {
            data[0] = (byte)(plain + note.marker);
            data[1] = (byte)(shared[0] == null && shared[1] == null ? 0 : 1);
            apdu.setOutgoingAndSend((short)0, (short)2);
        }
    }
}
