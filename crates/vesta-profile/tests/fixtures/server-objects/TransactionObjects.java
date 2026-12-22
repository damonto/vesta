package vesta.demo;

import javacard.framework.*;

public final class TransactionObjects extends Applet implements ExportedCounter {
    static final class Marker { short value = 23; }
    private static Object[] shared;
    private final Marker original = new Marker();
    private final Object[] edges = JCSystem.makeTransientObjectArray((short)2, JCSystem.CLEAR_ON_RESET);
    private Marker field;

    public static void install(byte[] bytes, short offset, byte length) {
        if (shared == null) shared = JCSystem.makeTransientObjectArray((short)1, JCSystem.CLEAR_ON_RESET);
        new TransactionObjects().register(bytes, (short)(offset + 1), bytes[offset]);
        short privileges = (short)(offset + 1 + bytes[offset]);
        short params = (short)(privileges + 1 + bytes[privileges]);
        if (bytes[params] == 8) {
            AID aid = JCSystem.lookupAID(bytes, (short)(params + 1), (byte)7);
            ExportedCounter service = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0);
            JCSystem.beginTransaction();
            service.add(bytes[(short)(params + 8)]);
            JCSystem.commitTransaction();
        }
    }
    public Shareable getShareableInterfaceObject(AID aid, byte parameter) {
        return this;
    }
    public short add(short mode) {
        Marker marker = new Marker();
        field = marker;
        edges[0] = marker;
        edges[1] = original;
        if (mode != 0) shared[0] = marker;
        if (mode == 2) {
            JCSystem.abortTransaction();
            return (short)(marker == null && field == null && edges[0] == null
                && shared[0] == null && edges[1] == original ? 1 : 0);
        }
        return marker.value;
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == 0x41) {
            byte commit = b[3];
            short mode = b[2];
            byte n = (byte)apdu.setIncomingAndReceive();
            AID aid = JCSystem.lookupAID(b, ISO7816.OFFSET_CDATA, n);
            ExportedCounter peer = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(aid,(byte)0);
            JCSystem.beginTransaction();
            short during = peer.add(mode);
            Object alias = shared[0];
            if (mode != 2) {
                if (commit == 0) JCSystem.abortTransaction();
                else JCSystem.commitTransaction();
            }
            b[0] = (byte)during;
            b[1] = (byte)(alias == null ? 0 : ((Marker)alias).value);
            b[2] = (byte)(shared[0] == null ? 0 : ((Marker)shared[0]).value);
            apdu.setOutgoingAndSend((short)0,(short)3);
        } else {
            b[0] = (byte)(field == null ? 0 : field.value);
            b[1] = (byte)(edges[0] == null ? 0 : ((Marker)edges[0]).value);
            b[2] = (byte)(edges[1] == original ? 1 : 0);
            b[3] = (byte)(shared[0] == null ? 0 : ((Marker)shared[0]).value);
            apdu.setOutgoingAndSend((short)0,(short)4);
        }
    }
}
