package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.RandomData;

public final class RandomApplet extends Applet {
    private RandomData.OneShot temporary;
    private final RandomData random;
    private final byte[] installed;
    private final byte[] saved;

    private RandomApplet() {
        random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        installed = new byte[16];
        saved = new byte[16];
        random.generateData(installed, (short)0, (short)16);
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new RandomApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public boolean select() {
        RandomData.OneShot.open(RandomData.ALG_FAST);
        return true;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            RandomData.OneShot.open(RandomData.ALG_FAST);
            return;
        }
        byte[] b = apdu.getBuffer();
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            b[0] = random.getAlgorithm();
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        case 0x41:
            Util.arrayCopyNonAtomic(installed, (short)0, b, (short)0, (short)16);
            apdu.setOutgoingAndSend((short)0, (short)16);
            return;
        case 0x42:
            Util.arrayCopyNonAtomic(installed, (short)0, saved, (short)0, (short)16);
            return;
        case 0x43:
            b[0] = Util.arrayCompare(installed, (short)0, saved, (short)0, (short)16);
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        case 0x44:
            random.setSeed(b, (short)0, (short)4);
            short end = random.nextBytes(b, (short)1, (short)16);
            b[0] = (byte)end;
            apdu.setOutgoingAndSend((short)0, end);
            return;
        case 0x45:
            try {
                RandomData.getInstance(b[ISO7816.OFFSET_P1]);
            } catch (CryptoException e) {
                ISOException.throwIt((short)(0x6a00 | e.getReason()));
            }
            return;
        case 0x46:
            try {
                random.generateData(installed, b[ISO7816.OFFSET_P1], b[ISO7816.OFFSET_P2]);
            } catch (CryptoException e) {
                ISOException.throwIt((short)(0x6a00 | e.getReason()));
            } catch (ArrayIndexOutOfBoundsException e) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            return;
        case 0x47: {
            RandomData.OneShot one = RandomData.OneShot.open(RandomData.ALG_FAST);
            RandomData parent = one;
            try {
                RandomData.OneShot.open(RandomData.ALG_FAST);
                ISOException.throwIt((short)0x6984);
            } catch (javacard.framework.SystemException e) {
                if (e.getReason() != javacard.framework.SystemException.NO_RESOURCE)
                    ISOException.throwIt((short)0x6984);
            }
            try {
                temporary = one;
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException expected) {}
            Object[] refs = new Object[1];
            try {
                refs[0] = parent;
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException expected) {}
            parent.setSeed(b, (short)0, (short)4);
            b[0] = parent.getAlgorithm();
            b[1] = (byte)one.nextBytes(b, (short)2, (short)8);
            one.close();
            one.close();
            RandomData.OneShot another = RandomData.OneShot.open(RandomData.ALG_SECURE_RANDOM);
            one.close();
            try {
                parent.getAlgorithm();
                ISOException.throwIt((short)0x6984);
            } catch (CryptoException e) {
                b[2] = (byte)e.getReason();
            }
            b[3] = another.getAlgorithm();
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        }
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
