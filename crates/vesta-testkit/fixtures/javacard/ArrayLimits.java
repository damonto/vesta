package vesta.limit;

import javacard.framework.*;

public final class ArrayLimits extends Applet {
    private boolean[] flags;
    private byte[] bytes;
    private short[] shorts;
    private int[] ints;
    private Object[] refs;
    private static int[] shared;

    public static void install(byte[] params, short offset, byte length) {
        new ArrayLimits().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte kind = buffer[ISO7816.OFFSET_P1];
        short n = (short)32767;
        short last = (short)(n - 1);
        if (buffer[ISO7816.OFFSET_INS] == 0x40) {
            switch (kind) {
            case 0: flags = new boolean[n]; flags[last] = true; break;
            case 1: bytes = new byte[n]; bytes[last] = 99; break;
            case 2: shorts = new short[n]; shorts[last] = 12345; break;
            case 3: ints = new int[n]; ints[last] = 0x1234abcd; shared = ints; break;
            case 4: refs = new Object[n]; refs[last] = this; break;
            default: ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
            }
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x42) {
            JCSystem.beginTransaction();
            short before = JCSystem.getUnusedCommitCapacity();
            int[] view = shared;
            short after = JCSystem.getUnusedCommitCapacity();
            int old = view[last];
            view[last] = 0;
            JCSystem.abortTransaction();
            buffer[0] = (byte)(before == after ? 1 : 0);
            buffer[1] = (byte)(view == shared ? 1 : 0);
            buffer[2] = (byte)(old == 0x1234abcd && view[last] == old ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)3);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x43) {
            // JCRE 6.2.8.2 checks the global reference before the index.
            try {
                refs[n] = buffer;
                ISOException.throwIt((short)0x6f01);
            } catch (SecurityException expected) {
                buffer[0] = 1;
            }
            try {
                refs[n] = this;
                ISOException.throwIt((short)0x6f02);
            } catch (ArrayIndexOutOfBoundsException expected) {
                buffer[1] = 1;
            }
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] == 0x44) {
            byte[] existing = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
            JCSystem.beginTransaction();
            byte[] created = (byte[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short)1);
            existing[0] = 42;
            JCSystem.abortTransaction();
            buffer[0] = (byte)(created == null ? 1 : 0);
            buffer[1] = existing[0];
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        short result;
        switch (kind) {
        case 0: n = (short)flags.length; result = (short)(flags[last] ? 1 : 0); break;
        case 1: n = (short)bytes.length; result = bytes[last]; break;
        case 2: n = (short)shorts.length; result = shorts[last]; break;
        case 3:
            n = (short)ints.length;
            result = (short)((ints[last] == 0x1234abcd && shared == ints) ? 1 : 0);
            break;
        case 4: n = (short)refs.length; result = (short)(refs[last] == this ? 1 : 0); break;
        case 5: n = (short)shared.length; result = (short)(shared[last] == 0x1234abcd ? 1 : 0); break;
        default: ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2); return;
        }
        Util.setShort(buffer,(short)0,n);
        Util.setShort(buffer,(short)2,result);
        apdu.setOutgoingAndSend((short)0,(short)4);
    }
}
