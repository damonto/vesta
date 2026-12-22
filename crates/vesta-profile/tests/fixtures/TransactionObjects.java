package vesta.demo;

import javacard.framework.*;

public final class TransactionObjects extends Applet implements ExportedCounter {
    static final class Marker {}
    private static Object[] published;
    private final Object[] aliases = JCSystem.makeTransientObjectArray((short)2, JCSystem.CLEAR_ON_RESET);
    private final Marker original = new Marker();
    private Marker persistent;

    public static void install(byte[] data, short off, byte len) {
        if (published == null) published = new Object[1];
        new TransactionObjects().register(data, (short)(off + 1), data[off]);
    }
    public Shareable getShareableInterfaceObject(AID aid, byte parameter) {
        return this;
    }
    public short add(short op) {
        Object peerAlias = published[0];
        boolean existed = peerAlias != null;
        aliases[0] = peerAlias;
        aliases[1] = original;
        if (op == 0) JCSystem.abortTransaction();
        else JCSystem.commitTransaction();
        short result = 0;
        if (existed) result += 2;
        if (peerAlias == null) result++;
        if (aliases[0] == null) result += 4;
        if (aliases[1] == original) result += 8;
        return result;
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        byte ins = b[1];
        byte commit = b[3];
        ExportedCounter peer = null;
        if (ins == 0x41) {
            byte n = (byte)apdu.setIncomingAndReceive();
            AID aid = JCSystem.lookupAID(b, ISO7816.OFFSET_CDATA,n);
            peer = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0);
        }
        JCSystem.beginTransaction();
        Marker local = new Marker();
        Marker old = original;
        aliases[0] = local;
        aliases[1] = original;
        persistent = local;
        short result = 0;
        if (ins == 0x41) {
            published[0] = local;
            result = peer.add(commit);
        } else if (commit == 0) JCSystem.abortTransaction();
        else JCSystem.commitTransaction();
        b[0] = (byte)(local == null ? 1 : 0);
        b[1] = (byte)(aliases[0] == null ? 1 : 0);
        b[2] = (byte)(old == original && aliases[1] == original ? 1 : 0);
        b[3] = (byte)(persistent == null ? 1 : 0);
        b[4] = (byte)result;
        apdu.setOutgoingAndSend((short)0, (short)5);
    }
}
