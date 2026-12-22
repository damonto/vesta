package vesta.demo;

import javacard.framework.*;

public final class DynamicStaticArrays extends Applet {
    private static byte[] shared;
    private byte[] saved;
    private static short[] shorts;
    private static int[] integers;
    private static boolean[] flags;

    public static void install(byte[] parameters, short offset, byte length) {
        new DynamicStaticArrays().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] command = apdu.getBuffer();
        switch (command[ISO7816.OFFSET_INS]) {
        case 0x40:
            saved = new byte[2];
            saved[0] = command[ISO7816.OFFSET_P1];
            shared = saved;
            return;
        case 0x41:
            saved = shared;
            return;
        case 0x42:
            saved[0] = command[ISO7816.OFFSET_P1];
            return;
        case 0x43:
            JCSystem.beginTransaction();
            shared[0] = command[ISO7816.OFFSET_P1];
            shared = new byte[2];
            JCSystem.abortTransaction();
            return;
        case 0x44:
            command[0] = (byte)(saved == shared ? 1 : 0);
            command[1] = shared[0];
            command[2] = saved[0];
            apdu.setOutgoingAndSend((short)0, (short)3);
            return;
        case 0x45:
            JCSystem.beginTransaction();
            Util.arrayFillNonAtomic(shared, (short)0, (short)1, command[ISO7816.OFFSET_P1]);
            JCSystem.abortTransaction();
            return;
        case 0x46:
            shorts = new short[1];
            integers = new int[1];
            flags = new boolean[1];
            shorts[0] = (short)0x89ab;
            integers[0] = 0xa1234567;
            flags[0] = true;
            return;
        case 0x47:
            Util.setShort(command, (short)0, shorts[0]);
            Util.setShort(command, (short)2, (short)(integers[0] >>> 16));
            Util.setShort(command, (short)4, (short)integers[0]);
            command[6] = (byte)(flags[0] ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)7);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
