package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.Util;
import vesta.base.ArrayOps;

public final class ArrayClient extends Applet {
    private boolean[] flag = new boolean[1];
    private byte[] octet = {127};
    private short[] half = {32767};
    private int[] full = {0x7fffffff};

    public static void install(byte[] params, short off, byte len) {
        new ArrayClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (ArrayOps.toggle(flag) != flag || ArrayOps.increment(octet) != octet
                || ArrayOps.increment(half) != half || ArrayOps.increment(full) != full) {
            ISOException.throwIt((short)0x6f01);
        }
        byte[] b = apdu.getBuffer();
        b[0] = flag[0] ? (byte)1 : (byte)0;
        b[1] = octet[0];
        Util.setShort(b, (short)2, half[0]);
        Util.setShort(b, (short)4, (short)(full[0] >>> 16));
        Util.setShort(b, (short)6, (short)full[0]);
        apdu.setOutgoingAndSend((short)0, (short)8);
    }
}
