package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.security.CryptoException;
import javacard.security.MessageDigest;

public final class DigestApplet extends Applet {
    public static void install(byte[] parameters, short offset, byte length) {
        new DigestApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        byte mode = buffer[ISO7816.OFFSET_P1];
        if (ins == 0x53) {
            MessageDigest.OneShot digest = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
            MessageDigest parent = digest;
            try {
                parent.update(buffer, (short)0, (short)0);
                ISOException.throwIt((short)0x6984);
            } catch (CryptoException failure) {
                if (failure.getReason() != CryptoException.ILLEGAL_USE)
                    ISOException.throwIt((short)0x6984);
            }
            try {
                MessageDigest.OneShot.open(MessageDigest.ALG_SHA);
                ISOException.throwIt((short)0x6984);
            } catch (javacard.framework.SystemException failure) {
                if (failure.getReason() != javacard.framework.SystemException.NO_RESOURCE)
                    ISOException.throwIt((short)0x6984);
            }
            digest.close();
            MessageDigest.OneShot next = MessageDigest.OneShot.open(MessageDigest.ALG_SHA_256);
            digest.close();
            try {
                parent.getAlgorithm();
                ISOException.throwIt((short)0x6984);
            } catch (CryptoException failure) {
                if (failure.getReason() != CryptoException.ILLEGAL_USE)
                    ISOException.throwIt((short)0x6984);
            }
            short length = command.setIncomingAndReceive();
            next.reset();
            short written = next.doFinal(buffer, command.getOffsetCdata(), length, buffer, (short)0);
            if (written != next.getLength()) ISOException.throwIt((short)0x6984);
            command.setOutgoingAndSend((short)0, written);
            return;
        }
        if (ins == 0x50) {
            try {
                MessageDigest algorithm = MessageDigest.getInstance(mode, buffer[ISO7816.OFFSET_P2] != 0);
                buffer[0] = algorithm.getAlgorithm();
                buffer[1] = algorithm.getLength();
                command.setOutgoingAndSend((short)0, (short)2);
            } catch (CryptoException failure) {
                ISOException.throwIt((short)(0x6a00 | failure.getReason()));
            }
            return;
        }
        if (ins != 0x51 && ins != 0x52) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        byte algorithm = ins == 0x52 ? buffer[ISO7816.OFFSET_P2] : MessageDigest.ALG_SHA_256;
        MessageDigest digest = MessageDigest.getInstance(algorithm, false);
        short length = command.setIncomingAndReceive();
        if (length < 1) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        short offset = command.getOffsetCdata();
        digest.update(buffer, offset, (short)1);
        if (mode == 1) digest.reset();
        if (mode == 3) {
            // Interleaving another object must preserve the original object's prefix.
            MessageDigest other = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
            other.update(buffer, offset, length);
            other.reset();
        }
        // The final fragment and output overlap. doFinal resets the instance for reuse.
        short written = digest.doFinal(buffer, (short)(offset + 1), (short)(length - 1), buffer, (short)0);
        if (mode == 2) written = digest.doFinal(buffer, (short)0, (short)0, buffer, (short)0);
        command.setOutgoingAndSend((short)0, written);
    }
}
