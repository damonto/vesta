package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.security.Checksum;
import javacard.security.CryptoException;

public final class ChecksumApplet extends Applet {
    private Checksum engine;

    public static void install(byte[] parameters, short offset, byte length) {
        new ChecksumApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        byte algorithm = buffer[ISO7816.OFFSET_P1];
        boolean shared = buffer[ISO7816.OFFSET_P2] != 0;
        short len;
        short offset;
        try {
            switch (ins) {
                case 0x40:
                    engine = Checksum.getInstance(algorithm, shared);
                    return;
                case 0x41:
                    buffer[0] = engine.getAlgorithm();
                    command.setOutgoingAndSend((short)0, (short)1);
                    return;
                case 0x42:
                    len = command.setIncomingAndReceive();
                    engine.init(buffer, command.getOffsetCdata(), len);
                    return;
                case 0x43:
                case 0x45:
                    len = command.setIncomingAndReceive();
                    if (ins == 0x45) JCSystem.beginTransaction();
                    engine.update(buffer, command.getOffsetCdata(), len);
                    if (ins == 0x45) {
                        engine = Checksum.getInstance(algorithm, false);
                        JCSystem.abortTransaction();
                    }
                    return;
                case 0x44:
                    len = command.setIncomingAndReceive();
                    offset = command.getOffsetCdata();
                    len = engine.doFinal(buffer, offset, len, buffer, offset);
                    command.setOutgoingAndSend(offset, len);
                    return;
                case 0x46:
                    len = engine.doFinal(buffer, (short)0, (short)0, buffer, (short)0);
                    command.setOutgoingAndSend((short)0, len);
                    return;
                case 0x47:
                    engine.doFinal(buffer, (short)0, (short)1, buffer, (short)-1);
                    return;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (CryptoException ex) {
            ISOException.throwIt((short)(0x6a00 | ex.getReason()));
        } catch (ArrayIndexOutOfBoundsException ex) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
    }
}
