package vesta.demo;

import javacard.framework.*;

public final class ReferenceGraph extends Applet {
    private Object[] root;
    private Object[] transientRoot;

    public static void install(byte[] args, short offset, byte length) {
        new ReferenceGraph().register(args, (short)(offset + 1), args[offset]);
    }

    private static Object[] pair(Object first, Object second) {
        Object[] result = new Object[2];
        result[0] = first;
        result[1] = second;
        return result;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        switch (buf[ISO7816.OFFSET_INS]) {
        case 0x40:
            Object[] previous = pair(null, this);
            previous[0] = previous;
            root = previous;
            byte[] payload = new byte[1];
            payload[0] = buf[ISO7816.OFFSET_P1];
            Object[] nested = pair(payload, this);
            root = pair(nested, nested);
            nested[1] = root;
            transientRoot = JCSystem.makeTransientObjectArray((short)2, JCSystem.CLEAR_ON_RESET);
            transientRoot[0] = pair(new Object(), null);
            return;
        case 0x41:
            Object[] child = (Object[])root[0];
            if (child != root[1] || child[1] != root) ISOException.throwIt((short)0x6984);
            buf[0] = ((byte[])child[0])[0];
            break;
        case 0x42:
            JCSystem.beginTransaction();
            root[0] = null;
            transientRoot[1] = new Object();
            JCSystem.abortTransaction();
            if (transientRoot[1] != null || root[0] != root[1]) ISOException.throwIt((short)0x6984);
            return;
        case 0x43:
            try {
                root[0] = buf;
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException e) {
                return;
            }
            return;
        case 0x44:
            buf[0] = (byte)(transientRoot[0] == null ? 0 : 1);
            break;
        case 0x45:
            Object edge = root[0];
            if (!(edge instanceof Object[]) || ((Object[])edge).length != 2
                    || JCSystem.isTransient(root) != JCSystem.NOT_A_TRANSIENT_OBJECT
                    || JCSystem.isTransient(transientRoot) != JCSystem.CLEAR_ON_RESET)
                ISOException.throwIt((short)0x6984);
            try {
                root[(short)-1] = null;
                ISOException.throwIt((short)0x6984);
            } catch (ArrayIndexOutOfBoundsException expected) { }
            try {
                root[0] = root[root.length];
                ISOException.throwIt((short)0x6984);
            } catch (ArrayIndexOutOfBoundsException expected) { }
            Object payloadObject = ((Object[])edge)[0];
            if (payloadObject instanceof Object[]) ISOException.throwIt((short)0x6984);
            try {
                root = (Object[])payloadObject;
                ISOException.throwIt((short)0x6984);
            } catch (ClassCastException expected) { }
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
