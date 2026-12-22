package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.base.FieldBase;

public final class StrippedReferenceClient extends Applet {
    public static void install(byte[] data, short offset, byte length) {
        new StrippedReferenceClient().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        FieldBase record = new FieldBase();
        short[] words = new short[1];
        record.words = words;
        record.label = this;
        record.words[0] = Util.makeShort(buffer[2], buffer[3]);
        buffer[0] = (byte)(record.label == this && record.words == words ? 1 : 0);
        Util.setShort(buffer, (short)1, words[0]);
        record.words = null;
        record.label = null;
        buffer[3] = (byte)(record.words == null && record.label == null ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
