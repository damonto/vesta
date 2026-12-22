package vesta.consumer;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import vesta.indirect.ItemArrays;

public final class ArrayClient extends Applet {
    private Object[] saved;

    public static void install(byte[] params, short offset, byte length) {
        new ArrayClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x40) {
            saved = ItemArrays.create((short)3);
        }
        buffer[0] = (byte)saved.length;
        buffer[1] = (byte)(ItemArrays.isItemArray(saved) && saved instanceof Exception[] && saved[0] == null && saved[2] == null ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
