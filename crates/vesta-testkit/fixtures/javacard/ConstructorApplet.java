package vesta.demo;

import javacard.framework.*;

public final class ConstructorApplet extends Applet {
    private short seed;
    private byte path;

    private ConstructorApplet() {
        this((short)0x1357);
        path += 4;
    }

    private ConstructorApplet(short value) {
        this(value, (byte)1);
        path += 2;
    }

    private ConstructorApplet(byte[] data, short offset) {
        this(Util.getShort(data, offset), (byte)8);
    }

    private ConstructorApplet(short value, byte route) {
        seed = value;
        path = route;
    }

    public static void install(byte[] params, short offset, byte length) {
        short privileges = (short)(offset + 1 + params[offset]);
        short appData = (short)(privileges + 1 + params[privileges]);
        ConstructorApplet applet;
        switch (params[appData]) {
            case 0:
                applet = new ConstructorApplet();
                break;
            case 1:
                applet = new ConstructorApplet((short)params[(short)(appData + 1)]);
                break;
            case 2:
                applet = new ConstructorApplet(params, (short)(appData + 1));
                break;
            default:
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                return;
        }
        try {
            applet.register(params, offset, (byte)4);
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        } catch (SystemException e) {
            if (e.getReason() != SystemException.ILLEGAL_VALUE) throw e;
        }
        try {
            applet.register(params, offset, params[offset]);
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        } catch (SystemException e) {
            if (e.getReason() != SystemException.ILLEGAL_AID) throw e;
        }
        applet.register(params, (short)(offset + 1), params[offset]);
        try {
            applet.register();
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        } catch (SystemException e) {
            if (e.getReason() != SystemException.ILLEGAL_AID) throw e;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            try {
                register();
            } catch (SystemException e) {
                Util.setShort(buffer, (short)0, e.getReason());
                apdu.setOutgoingAndSend((short)0, (short)2);
            }
            return;
        }
        if (buffer[ISO7816.OFFSET_INS] != 0x40)
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        Util.setShort(buffer, (short)0, seed);
        buffer[2] = path;
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}
