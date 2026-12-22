package vesta.demo;

import javacard.framework.*;

public final class StaticArrays extends Applet {
    private static final byte[] bytes = {(byte)0x91, 2, 3};
    private static final short[] shorts = {(short)0x8123};
    private static final boolean[] flags = {false, true};
    private final byte[] alias;

    private StaticArrays() {
        alias = bytes;
    }

    public static void install(byte[] params, short offset, byte length) {
        new StaticArrays().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte instruction = buffer[ISO7816.OFFSET_INS];
        if (instruction == 0x40) {
            if (alias != bytes) ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            buffer[0] = alias[0];
            Util.setShort(buffer, (short)1, shorts[0]);
            buffer[3] = (byte)(flags[0] ? 1 : 0);
            buffer[4] = (byte)(flags[1] ? 1 : 0);
            command.setOutgoingAndSend((short)0, (short)5);
            return;
        }
        JCSystem.beginTransaction();
        alias[0] = buffer[ISO7816.OFFSET_P1];
        shorts[0] = Util.getShort(buffer, ISO7816.OFFSET_P1);
        flags[0] = true;
        if (instruction == 0x41) JCSystem.commitTransaction();
        else if (instruction == 0x42) JCSystem.abortTransaction();
        else ISOException.throwIt(ISO7816.SW_DATA_INVALID);
    }
}
