package vesta.demo;

import javacard.framework.*;

// Two instances exchange the exported counter service. Counter commands that
// change the transaction are executed by the server, including in a helper.
public final class PeerTransaction extends Applet implements ExportedCounter {
    private static short[] fixed = { 11, 12 };
    private static short[] allocated;
    private static Object[] refs;
    private static final class Box { short value; }
    private static Object[] boxes;
    private short scalar;
    private static Object[] nestedRoot;
    private final Box privateBox = new Box();
    private final Object[] nested = new Object[2];
    private PeerTransaction() {
        privateBox.value = 27;
        nested[0] = privateBox;
        nested[1] = nested;
    }
    private final short[] values = new short[1];

    public static void install(byte[] data, short offset, byte length) {
        if (allocated == null) allocated = new short[2];
        if (refs == null) refs = new Object[1];
        if (nestedRoot == null) nestedRoot = new Object[2];
        if (boxes == null) {
            boxes = new Object[1];
            boxes[0] = new Box();
        }
        new PeerTransaction().register(data, (short)(offset + 1), data[offset]);
        short params=(short)(offset+1+data[offset]);
        params=(short)(params+1+data[params]);
        if (data[params] == 8) {
            AID server=JCSystem.lookupAID(data, (short)(params+1), (byte)7);
            ExportedCounter service=(ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server,(byte)5);
            JCSystem.beginTransaction();
            service.add(data[(short)(params+8)]);
            JCSystem.commitTransaction();
        }
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return this;
    }

    private void change(short command) {
        if (command == 1) JCSystem.beginTransaction();
        if (command == 2) JCSystem.commitTransaction();
        if (command == 3) JCSystem.abortTransaction();
    }

    public short add(short command) {
        if (command == 4) scalar++;
        else if (command == 5) values[0]++;
        else if (command == 9) return ++fixed[1];
        else if (command == 10) return ++allocated[1];
        else if (command == 16) return ++((Box)boxes[0]).value;
        else if (command == 20) { refs[0] = nestedRoot; nestedRoot[1] = nestedRoot; return (short)(((Object[])refs[0])[1] == nestedRoot ? 37 : 0); }
        else if (command == 18) { privateBox.value++; refs[0] = privateBox; return ((Box)refs[0]).value; }
        else if (command == 19) { nested[0] = null; refs[0] = nested; return (short)(((Object[])refs[0])[1] == nested ? 31 : 0); }
        else if (command == 13) { refs[0] = values; return (short)1; }
        else if (command == 14) { refs[0] = null; return (short)0; }
        else change(command);
        return (short)(scalar + values[0]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        short which = b[ISO7816.OFFSET_P1];
        if (which == 22) { Util.setShort(b,(short)0,(short)(nested[0] == privateBox ? 1 : 0)); } else if (which == 21) { Util.setShort(b, (short)0, privateBox.value); } else if (which == 17) {
            Util.setShort(b, (short)0, ((Box)boxes[0]).value);
        } else if (which == 15) {
            Util.setShort(b, (short)0, refs[0] != null ? (short)1 : (short)0);
        } else if (which == 11 || which == 12) {
            Util.setShort(b, (short)0, which == 11 ? fixed[1] : allocated[1]);
        } else if (which == 0) {
            Util.setShort(b, (short)0, (short)(scalar + values[0]));
        } else {
            byte length = (byte)apdu.setIncomingAndReceive();
            AID server = JCSystem.lookupAID(b, ISO7816.OFFSET_CDATA, length);
            ExportedCounter service = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
            if (which == 1 || which == 2) {
                JCSystem.beginTransaction();
                scalar++;
                service.add((short)4);
                service.add(which == 1 ? (short)2 : (short)3);
            } else if (which == 3 || which == 4) {
                service.add((short)1);
                scalar++;
                service.add((short)4);
                if (which == 3) JCSystem.commitTransaction();
                else JCSystem.abortTransaction();
            } else if (which == 5 || which == 6) {
                JCSystem.beginTransaction();
                service.add((short)5);
                if (which == 5) JCSystem.commitTransaction();
                else JCSystem.abortTransaction();
            } else if (which == 9 || which == 10 || which == 13 || which == 14 || which == 18 || which == 19 || which == 20 || which == 16) {
                JCSystem.beginTransaction();
                short answer = service.add(which);
                Box alias = which == 18 ? (Box)refs[0] : null;
                Object[] arrayAlias = which == 19 ? (Object[])refs[0] : null;
                short observed = which == 18 || which == 19 || which == 20 ? answer : which == 16 ? ((Box)boxes[0]).value : which == 9 ? fixed[1] : which == 10 ? allocated[1] : refs[0] != null ? (short)1 : (short)0;
                if (b[ISO7816.OFFSET_P2] == 1) JCSystem.commitTransaction();
                else JCSystem.abortTransaction();
                Util.setShort(b, (short)0, arrayAlias != null ? (short)(arrayAlias[0] == null ? 31 : 33) : alias == null ? observed : alias.value);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            } else {
                try {
                    if (which == 7) JCSystem.beginTransaction();
                    service.add(which == 7 ? (short)1 : (short)2);
                    ISOException.throwIt((short)0x6a80);
                } catch (TransactionException e) {
                    short reason = e.getReason();
                    if (which == 7) JCSystem.abortTransaction();
                    ISOException.throwIt((short)(0x6300 | reason));
                }
            }
            if (JCSystem.getTransactionDepth() != 0) ISOException.throwIt((short)0x6a81);
            Util.setShort(b, (short)0, scalar);
        }
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
