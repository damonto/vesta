package vesta.demo;

import javacard.framework.*;

public final class StrippedArrayImage extends Applet {
    private static final short[] totals = {(short)0x8123};
    private static final byte[] amounts = {7};

    private StrippedArrayImage() {}

    public static void install(byte[] params, short offset, byte length) {
        new StrippedArrayImage().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == (byte)0x41) {
            totals[0] += amounts[0];
        }
        Util.setShort(buffer, (short)0, totals[0]);
        command.setOutgoingAndSend((short)0, (short)2);
    }
}
