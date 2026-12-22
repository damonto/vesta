package vesta.demo;

import javacard.framework.*;

public final class StrippedArrayBinding extends Applet {
    private static short[] first = {(short)12};
    private static short[] second = {(short)34};

    private StrippedArrayBinding() {}

    public static void install(byte[] params, short offset, byte length) {
        new StrippedArrayBinding().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        switch (data[ISO7816.OFFSET_INS]) {
        case 0x41: first = second; break;
        case 0x42: first = null; break;
        case 0x43: second[0]++; break;
        }
        Util.setShort(data, (short)0, first == null ? (short)-1 : first[0]);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
