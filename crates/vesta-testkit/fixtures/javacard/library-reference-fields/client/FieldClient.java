package vesta.client;

import javacard.framework.*;
import vesta.base.FieldBase;

final class Child extends FieldBase {
    public void store(byte[] next) { data = next; }
    public byte read() { return data[0]; }
}

public final class FieldClient extends Applet {
    private Child record = new Child();
    public static void install(byte[] params, short offset, byte length) {
        new FieldClient().register(params, (short)(offset + 1), params[offset]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == 0x40) {
            record.label = this;
            record.setWords(new short[1]);
            record.words[0] = 0x1234;
            byte[] data = new byte[1];
            data[0] = 42;
            record.store(data);
        }
        if (b[1] == 0x42) {
            JCSystem.beginTransaction();
            record.words = null;
            record.label = null;
            record.store(null);
            JCSystem.abortTransaction();
        }
        if (b[1] == 0x43) {
            try {
                record.label = b;
                ISOException.throwIt((short)0x6f01);
            } catch (SecurityException expected) {
                if (record.label != this) ISOException.throwIt((short)0x6f02);
            }
        }
        b[0] = (byte)(record.label == this ? 1 : 0);
        b[1] = record.read();
        Util.setShort(b, (short)2, record.getWords()[0]);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
