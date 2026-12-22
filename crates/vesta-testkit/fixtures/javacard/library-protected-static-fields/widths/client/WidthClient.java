package vesta.widthclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.counters.Counters;

final class Child extends Counters {
    static void store() {
        Counters.enabled = true;
        Counters.small = -3;
        Counters.medium = (short)0x89ab;
        Counters.wide = 0x89abcdef;
    }

    static void read(byte[] buffer) {
        buffer[0] = Counters.enabled ? (byte)1 : (byte)0;
        buffer[1] = Counters.small;
        Util.setShort(buffer, (short)2, Counters.medium);
        Util.setShort(buffer, (short)4, (short)(Counters.wide >>> 16));
        Util.setShort(buffer, (short)6, (short)Counters.wide);
    }
}

public final class WidthClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new WidthClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == (byte)0x40) Child.store();
        Child.read(buffer);
        apdu.setOutgoingAndSend((short)0, (short)8);
    }
}
