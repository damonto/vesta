package vesta.numeric;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class NumericOpcodes extends Applet {
    private int saved;

    public static void install(byte[] params, short offset, byte length) {
        new NumericOpcodes().register(params, (short)(offset + 1), params[offset]);
    }

    private static int arithmetic(int x, int y) {
        x++;
        y -= 1300;
        int product = -x * y;
        return ((product / x) ^ (product % y)) + ((x & y) | (x - y));
    }

    private static int dense(int x) {
        switch (x) {
        case 100000: return -1;
        case 100001: return 2;
        case 100002: return 3;
        case 100003: return 4;
        default: return 5;
        }
    }

    private static int sparse(int x) {
        switch (x) {
        case -100000: return 0x13579;
        case 12345: return -0x24680;
        case 200000: return 0x35791;
        default: return 0x45678;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        short arg = Util.getShort(buffer, (short)2);
        int x = 100000 + arg;
        if (buffer[1] == 0x40) saved = arithmetic(x, arg);
        else if (buffer[1] == 0x41) saved = dense(x);
        else if (buffer[1] == 0x42) saved = sparse(x - 100000);
        else saved = (byte)x;
        Util.setShort(buffer, (short)0, (short)(saved >>> 16));
        Util.setShort(buffer, (short)2, (short)saved);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
