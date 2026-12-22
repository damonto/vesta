package vesta.demo;

import javacard.framework.*;
import uicc.usim.suci.*;

public final class SuciApplet extends Applet implements SUCICalculator {
    private byte mode;
    private final Calculator helper = new Calculator();
    private static final byte[] OWNER = {(byte)0xf0,0x56,0x45,0x53,(byte)0xe1,1,1};

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return helper;
    }

    private SUCICalculator peer() {
        AID owner = JCSystem.lookupAID(OWNER, (short)0, (byte)OWNER.length);
        return (SUCICalculator)JCSystem.getAppletShareableInterfaceObject(owner, (byte)0);
    }

    private static final class Calculator implements SUCICalculator {
        public short getSUCI(byte[] buffer, short offset, short length) {
            short count = writeIdentity(buffer, offset, length);
            buffer[(short)(offset + count - 1)] = 0x43;
            return count;
        }
    }

    public static void install(byte[] params, short offset, byte length) {
        new SuciApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[ISO7816.OFFSET_INS]) {
            case 0x40:
                SUCIRegistry.registerSUCICalculator(this);
                break;
            case 0x41:
                SUCIRegistry.deregisterSUCICalculator(this);
                break;
            case 0x42:
                mode = b[ISO7816.OFFSET_P1];
                break;
            case 0x43:
                SUCIRegistry.registerSUCICalculator(null, this);
                break;
            case 0x44:
                SUCIRegistry.registerSUCICalculator(new Calculator());
                break;
            case 0x45:
                SUCIRegistry.registerSUCICalculator(new AID(b, (short)0, (byte)5), this);
                break;
            case 0x46:
                JCSystem.beginTransaction();
                SUCIRegistry.deregisterSUCICalculator(this);
                JCSystem.abortTransaction();
                break;
            case 0x47:
                SUCIRegistry.registerSUCICalculator(peer());
                break;
            case 0x48:
                SUCIRegistry.deregisterSUCICalculator(peer());
                break;
            case 0x49:
                JCSystem.beginTransaction();
                SUCIRegistry.registerSUCICalculator(peer());
                JCSystem.abortTransaction();
                break;
            case 0x4a:
            case 0x4b:
                short received = apdu.setIncomingAndReceive();
                AID usim = new AID(b, ISO7816.OFFSET_CDATA, (byte)received);
                if (b[ISO7816.OFFSET_INS] == 0x4a)
                    SUCIRegistry.registerSUCICalculator(usim, this);
                else
                    SUCIRegistry.deregisterSUCICalculator(usim, this);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (NullPointerException e) {
            ISOException.throwIt((short)0x6a09);
        } catch (SystemException e) {
            ISOException.throwIt((short)(0x6b00 | e.getReason()));
        } catch (SUCIException e) {
            ISOException.throwIt((short)(0x6a00 | e.getReason()));
        }
    }

    public short getSUCI(byte[] b, short off, short max) {
        if (mode == 1) ISOException.throwIt((short)0x6f21);
        if (mode == 2) return (short)-1;
        short count = writeIdentity(b, off, max);
        if (mode == 3) {
            try {
                JCSystem.makeTransientByteArray((short)1, JCSystem.CLEAR_ON_DESELECT);
                b[(short)(off + count - 1)] = 0;
            } catch (SystemException e) {
                b[(short)(off + count - 1)] = (byte)e.getReason();
            }
        }
        return count;
    }

    private static short writeIdentity(byte[] b, short off, short max) {
        if (max < 11) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        b[off++] = (byte)0xa1;
        b[off++] = 9;
        b[off++] = 1;
        b[off++] = 0;
        b[off++] = (byte)0xf1;
        b[off++] = 0x10;
        b[off++] = (byte)0xf0;
        b[off++] = (byte)0xff;
        b[off++] = 0;
        b[off++] = 0;
        b[off] = 0x21;
        return 11;
    }
}
