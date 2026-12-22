package vesta.demo;

import javacard.framework.*;
import org.globalplatform.GPSystem;

public final class GpStateApplet extends Applet {
    private byte selectedState;

    public static void install(byte[] params, short offset, byte length) {
        new GpStateApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public boolean select() {
        selectedState = GPSystem.getCardContentState();
        return true;
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        if (ins == 0x43) {
            buffer[0] = GPSystem.getCardState();
            command.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        if (ins == 0x41 || ins == 0x42) {
            if (ins == 0x42) JCSystem.beginTransaction();
            buffer[0] = (byte)(GPSystem.setCardContentState(buffer[ISO7816.OFFSET_P1]) ? 1 : 0);
            if (ins == 0x42) JCSystem.abortTransaction();
            buffer[1] = GPSystem.getCardContentState();
            command.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (ins != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        buffer[0] = selectedState;
        buffer[1] = GPSystem.getCardContentState();
        command.setOutgoingAndSend((short)0, (short)2);
    }
}
