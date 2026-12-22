package vesta.client;
import javacard.framework.*;
import vesta.base.Label;
import vesta.base.Record;

final class Local implements Label {
    public short value() { return 42; }
}
public final class FieldClient extends Applet {
    private Record saved = new Record();
    private Local label = new Local();
    public static void install(byte[] p, short off, byte len) { new FieldClient().register(p, (short)(off + 1), p[off]); }
    public void process(APDU cmd) {
        if (selectingApplet()) return;
        byte[] buffer = cmd.getBuffer();
        if (buffer[1] == 0x40) {
            Label[] items = new Label[1];
            items[0] = label;
            saved.set(saved, label, items);
            if (saved.next != saved || saved.tag != label || saved.items != items)
                ISOException.throwIt((short)0x6f01);
            JCSystem.beginTransaction();
            saved.next = null;
            saved.tag = null;
            saved.items = null;
            JCSystem.abortTransaction();
        }
        if (saved.next != saved || saved.get() != label || saved.items[0] != label)
            ISOException.throwIt((short)0x6f02);
        buffer[0] = (byte)saved.tag.value();
        cmd.setOutgoingAndSend((short)0, (short)1);
    }
}
