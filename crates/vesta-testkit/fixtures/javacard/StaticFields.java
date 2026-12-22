package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

public final class StaticFields extends Applet {
    private static short value = (short)0x8001;
    private static byte marker = (byte)0xDB;
    private static boolean enabled = true;
    private static byte instanceCount;
    private final byte ordinal;

    private StaticFields() {
        instanceCount++;
        ordinal = instanceCount;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new StaticFields().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        if (ins == 0x45) {
            Util.setShort(buffer, (short)0, value);
            Util.setShort(buffer, (short)2, (short)marker);
            buffer[4] = (byte)(enabled ? 1 : 0);
            buffer[5] = instanceCount;
            buffer[6] = ordinal;
            command.setOutgoingAndSend((short)0, (short)7);
            return;
        }
        if (ins != 0x46 && ins != 0x47 && ins != 0x48)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        JCSystem.beginTransaction();
        value = Util.getShort(buffer, ISO7816.OFFSET_P1);
        marker = buffer[ISO7816.OFFSET_P2];
        enabled = !enabled;
        if (ins == 0x47) JCSystem.abortTransaction();
        else if (ins == 0x48) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        else JCSystem.commitTransaction();
    }
}
