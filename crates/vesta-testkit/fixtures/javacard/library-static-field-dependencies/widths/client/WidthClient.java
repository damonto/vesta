package vesta.valueclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.valuebridge.Bridge;

public final class WidthClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new WidthClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == (byte)0x40) Bridge.set();
        buffer[0] = Bridge.flag();
        buffer[1] = Bridge.small();
        Util.setShort(buffer, (short)2, Bridge.medium());
        int wide = Bridge.wide();
        Util.setShort(buffer, (short)4, (short)(wide >>> 16));
        Util.setShort(buffer, (short)6, (short)wide);
        apdu.setOutgoingAndSend((short)0, (short)8);
    }
}
