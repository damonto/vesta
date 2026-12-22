package vesta.demo;

import java.io.IOException;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

final class LocalIOException extends IOException {}

public final class IOExceptionApplet extends Applet {
    private IOException saved;

    public static void install(byte[] data, short offset, byte length) {
        new IOExceptionApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        IOException original;
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            original = new IOException();
            if (original == saved) ISOException.throwIt((short)0x6f01);
            saved = original;
            break;
        case 0x41:
            original = saved;
            break;
        case 0x42:
            original = new LocalIOException();
            saved = original;
            break;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            return;
        }
        try {
            try {
                throw original;
            } catch (IOException exact) {
                if (exact != original) ISOException.throwIt((short)0x6f02);
                throw exact;
            }
        } catch (Exception parent) {
            buffer[0] = (byte)(parent instanceof LocalIOException ? 2 : parent instanceof IOException ? 1 : 0);
            buffer[1] = (byte)(parent == saved ? 1 : 0);
            buffer[2] = (byte)(parent instanceof RuntimeException ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)3);
        }
    }
}
