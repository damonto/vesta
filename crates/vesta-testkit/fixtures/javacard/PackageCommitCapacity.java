package vesta.capacity;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.TransactionException;

class Record {
    int a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p;
    short marker;
    Record link;

    void writeFields() {
        a = 1; b = 1; c = 1; d = 1; e = 1; f = 1; g = 1; h = 1;
        i = 1; j = 1; k = 1; l = 1; m = 1; n = 1; o = 1; p = 1;
    }
}

public final class PackageCommitCapacity extends Applet {
    private static Object[] records;
    private final Record candidate = new Record();

    public static void install(byte[] data, short offset, byte length) {
        new PackageCommitCapacity().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[1]) {
        case 0x40:
            Object[] entries = new Object[512];
            for (short i = 0; i < 512; ++i) entries[i] = new Record();
            records = entries;
            return;
        case 0x41:
            Record last = (Record)records[511];
            JCSystem.beginTransaction();
            try {
                for (short i = 0; i < 512; ++i) ((Record)records[i]).writeFields();
            } catch (TransactionException ex) {
                buffer[0] = (byte)ex.getReason();
            }
            buffer[1] = (byte)JCSystem.getUnusedCommitCapacity();
            last.marker = 7;
            buffer[2] = (byte)JCSystem.getUnusedCommitCapacity();
            try {
                last.link = candidate;
            } catch (TransactionException ex) {
                buffer[3] = (byte)ex.getReason();
            }
            JCSystem.commitTransaction();
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x42:
            Record tail = (Record)records[511];
            buffer[0] = (byte)((Record)records[0]).a;
            buffer[1] = (byte)tail.o;
            buffer[2] = (byte)tail.p;
            buffer[3] = (byte)tail.marker;
            buffer[4] = (byte)(tail.link == null ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)5);
            return;
        default:
            ISOException.throwIt((short)0x6d00);
        }
    }
}
