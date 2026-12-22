package vesta.demo;

import javacard.framework.*;
import javacardx.framework.util.ArrayLogic;
import javacardx.framework.util.intx.JCint;

public final class IntArrayApplet extends Applet {
    private static final int[] initial = { 0x80000001, 0x12345678 };
    private final int[] values = new int[2];
    private final int[] scratch = JCint.makeTransientIntArray((short)2, JCSystem.CLEAR_ON_RESET);

    public static void install(byte[] params, short offset, byte length) {
        new IntArrayApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        byte action = buf[ISO7816.OFFSET_INS];
        short index = buf[ISO7816.OFFSET_P1];
        if (action == 0x43) {
            int[] work = (int[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_INT, (short)3);
            work[0] = JCint.makeInt((short)0x8000, (short)1);
            work[1] = JCint.makeInt((byte)0x12, (byte)0x34, (byte)0x56, (byte)0x78);
            ArrayLogic.arrayFillGeneric(work, (short)2, (short)1, work, (short)1);
            ArrayLogic.arrayCopyRepack(work, (short)0, (short)3, buf, (short)0);
            if (ArrayLogic.arrayCompareGeneric(work, (short)0, work, (short)1, (short)1) >= 0
                    || ArrayLogic.arrayFindGeneric(work, (short)1, buf, (short)4) != 1
                    || JCSystem.isTransient(work) != JCSystem.CLEAR_ON_RESET) {
                ISOException.throwIt((short)0x6f01);
            }
            apdu.setOutgoingAndSend((short)0, (short)12);
            return;
        }
        if (action == 0x41 || action == 0x42) {
            apdu.setIncomingAndReceive();
            JCSystem.beginTransaction();
            int value = JCint.getInt(buf, ISO7816.OFFSET_CDATA);
            values[index] = value;
            scratch[index] = value;
            if (action == 0x41) JCSystem.commitTransaction();
            else JCSystem.abortTransaction();
        }
        JCint.setInt(buf, (short)0, initial[index]);
        JCint.setInt(buf, (short)4, values[index]);
        JCint.setInt(buf, (short)8, scratch[index]);
        apdu.setOutgoingAndSend((short)0, (short)12);
    }
}
