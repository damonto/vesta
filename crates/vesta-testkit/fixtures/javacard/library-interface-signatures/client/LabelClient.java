package vesta.client;

import javacard.framework.*;
import vesta.base.*;

final class Local implements Label {
    public short value() { return 42; }
}

public final class LabelClient extends Applet {
    private Label[] saved;
    private Local label = new Local();
    public static void install(byte[] p, short offset, byte length) {
        new LabelClient().register(p, (short)(offset + 1), p[offset]);
    }
    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[1] == 0x40) {
            saved = Ops.create((short)2);
            if (saved.length != 2 || saved[1] != null || Ops.replace(saved, label) != saved)
                ISOException.throwIt((short)0x6f01);
        }
        Label item = Ops.identity(Ops.first(saved));
        if (item != label) ISOException.throwIt((short)0x6f02);
        buffer[0] = (byte)item.value();
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
