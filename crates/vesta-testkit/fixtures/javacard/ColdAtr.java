package vesta.demo;

import javacard.framework.*;
import org.globalplatform.GPSystem;

public final class ColdAtr extends Applet {
    public static void install(byte[] args, short off, byte len) {
        new ColdAtr().register(args, (short)(off + 1), args[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        apdu.setIncomingAndReceive();
        boolean abort = buffer[2] == 1;
        if (abort) JCSystem.beginTransaction();
        boolean changed = GPSystem.setATRHistBytes(buffer, ISO7816.OFFSET_CDATA, buffer[4]);
        if (abort) JCSystem.abortTransaction();
        if (!changed) ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }
}
