package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacardx.framework.tlv.BERTag;
import javacardx.framework.tlv.PrimitiveBERTag;

public final class PersistentTagApplet extends Applet {
    private PrimitiveBERTag tag = new PrimitiveBERTag();
    private BERTag alias = tag;

    public static void install(byte[] data, short offset, byte length) {
        new PersistentTagApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        switch (buf[ISO7816.OFFSET_INS]) {
        case 0x40:
            tag.init((byte)2, (short)0x1234);
            return;
        case 0x41:
            JCSystem.beginTransaction();
            tag.init((byte)0, (short)4);
            alias = new PrimitiveBERTag();
            JCSystem.abortTransaction();
            return;
        case 0x42:
            if (alias != tag) ISOException.throwIt((short)0x6985);
            short length = alias.toBytes(buf, (short)0);
            apdu.setOutgoingAndSend((short)0, length);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
