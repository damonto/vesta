package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.security.MessageDigest;

public final class DigestFields extends Applet {
    private final MessageDigest primary;
    private MessageDigest secondary;

    private DigestFields() {
        primary = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        secondary = primary;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new DigestFields().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte mode = buffer[ISO7816.OFFSET_P1];
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x60:
                buffer[0] = (byte)(primary == secondary ? 1 : 0);
                buffer[1] = primary.getAlgorithm();
                buffer[2] = secondary.getLength();
                command.setOutgoingAndSend((short)0, (short)3);
                return;
            case 0x61:
                short size = command.setIncomingAndReceive();
                primary.update(buffer, command.getOffsetCdata(), size);
                return;
            case 0x62:
                MessageDigest digest = mode == 0 ? primary : secondary;
                short written = digest.doFinal(buffer, (short)0, (short)0, buffer, (short)0);
                command.setOutgoingAndSend((short)0, written);
                return;
            case 0x63:
                JCSystem.beginTransaction();
                secondary = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
                if (mode == 0) JCSystem.abortTransaction();
                else JCSystem.commitTransaction();
                return;
            case 0x64:
                secondary = primary;
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
