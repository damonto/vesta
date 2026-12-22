package vesta.demo;

import javacard.framework.*;

public final class PackageReferenceArrays extends Applet {
    private static final byte[] root = { 3 };
    private static Object[] shared;
    private Object[] saved;
    private byte[] child;

    public static void install(byte[] b, short o, byte l) {
        new PackageReferenceArrays().register(b, (short)(o + 1), b[o]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x40:
            saved = new Object[2];
            saved[0] = root;
            shared = saved;
            return;
        case 0x41:
            saved = shared;
            return;
        case 0x42:
            shared[1] = root;
            return;
        case 0x43:
            JCSystem.beginTransaction();
            shared[0] = null;
            shared = new AID[1];
            JCSystem.abortTransaction();
            return;
        case 0x44:
            shared = new AID[1];
            return;
        case 0x45:
            saved[0] = new Object();
            return;
        case 0x46:
            b[0] = (byte)(saved == shared ? 1 : 0);
            b[1] = (byte)(saved[0] == root ? 1 : 0);
            b[2] = (byte)(saved[1] == root ? 1 : 0);
            b[3] = (byte)(shared instanceof AID[] ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x48:
            b[0] = (byte)(saved == shared ? 1 : 0);
            b[1] = (byte)(saved instanceof AID[] ? 1 : 0);
            b[2] = (byte)(shared instanceof AID[] ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)3);
            return;
        case 0x49:
            child = new byte[1];
            child[0] = b[2];
            saved = new Object[2];
            if (b[3] == 0) {
                saved[0] = child;
                saved[1] = child;
                shared = saved;
            } else {
                shared = saved;
                shared[0] = child;
                shared[1] = child;
            }
            return;
        case 0x4a:
            child = (byte[])shared[0];
            child[0] = b[2];
            return;
        case 0x4b:
            JCSystem.beginTransaction();
            shared[1] = new byte[3];
            ((byte[])shared[0])[0] = b[2];
            JCSystem.abortTransaction();
            return;
        case 0x4c:
            b[0] = child[0];
            b[1] = (byte)(child == shared[1] ? 1 : 0);
            b[2] = (byte)(child == shared[0] ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)3);
            return;
        default: ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
