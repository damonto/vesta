package vesta.peerbuffer;

import javacard.framework.*;

interface PeerValue {
    short value();
}

abstract class PeerBase extends Applet implements Shareable {}

final class PeerHelper implements Shareable {
    public boolean equals(Object other) { return other == null; }
}

public final class PeerBuffer extends PeerBase implements PeerValue {
    private Shareable helper = new PeerHelper();
    private final byte[] ordinary = new byte[1];

    public short value() { return 17; }

    public static void install(byte[] parameters, short offset, byte length) {
        new PeerBuffer().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        if (parameter == -5)
            return !SensitiveArrays.isIntegritySensitiveArraysSupported()
                    && !SensitiveArrays.isIntegritySensitive(ordinary) ? this : null;
        if (parameter == -6) {
            try {
                SensitiveArrays.isIntegritySensitive(null);
            } catch (NullPointerException expected) {
                return this;
            }
            return null;
        }
        if (parameter == 12 || parameter == 13) return helper;
        if (parameter >= 3) return this;
        try {
            if (parameter == -3 || parameter == -4) {
                APDU current = APDU.getCurrentAPDU();
                if (current.getCurrentState() != APDU.STATE_FULL_INCOMING
                        || current.getIncomingLength() != 7
                        || current.getOffsetCdata() != 5
                        || current.isISOInterindustryCLA()) return null;
                if (parameter == -4) current.setOutgoingAndSend((short)3, (short)1);
                return this;
            }
            byte[] buffer = parameter < 0 ? APDU.getCurrentAPDU().getBuffer() : APDU.getCurrentAPDUBuffer();
            return (parameter == 1 || parameter == -1) && buffer[ISO7816.OFFSET_P2] == 42 ? this : null;
        } catch (SecurityException denied) {
            return parameter == 2 || parameter == -2 ? this : null;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte length = (byte)apdu.setIncomingAndReceive();
        AID target = JCSystem.lookupAID(buffer, ISO7816.OFFSET_CDATA, length);
        Shareable reply = JCSystem.getAppletShareableInterfaceObject(target, buffer[ISO7816.OFFSET_P1]);
        if (buffer[ISO7816.OFFSET_P1] == -4 && reply != null) return;
        if (buffer[ISO7816.OFFSET_P1] >= 3) {
            try {
                if (buffer[ISO7816.OFFSET_P1] == 9) {
                    buffer[0] = (byte)((PeerValue)reply).value();
                    apdu.setOutgoingAndSend((short)0, (short)1);
                    return;
                }
                boolean applet;
                if (buffer[ISO7816.OFFSET_P1] == 3) applet = reply instanceof Applet;
                else if (buffer[ISO7816.OFFSET_P1] == 4) applet = (Applet)reply != null;
                else if (buffer[ISO7816.OFFSET_P1] == 5) applet = reply instanceof PeerBuffer;
                else if (buffer[ISO7816.OFFSET_P1] == 6) applet = (PeerBuffer)reply != null;
                else if (buffer[ISO7816.OFFSET_P1] == 7) applet = reply instanceof PeerBase;
                else if (buffer[ISO7816.OFFSET_P1] == 8) applet = (PeerBase)reply != null;
                else if (buffer[ISO7816.OFFSET_P1] == 10 || buffer[ISO7816.OFFSET_P1] == 12)
                    applet = ((Object)reply).equals(null);
                else applet = ((Object)reply).equals(reply);
                buffer[0] = (byte)(applet ? 1 : 0);
            } catch (SecurityException denied) {
                buffer[0] = 2;
            } catch (ClassCastException incompatible) {
                buffer[0] = 3;
            }
        } else {
            buffer[0] = (byte)(reply == null ? 0 : 1);
        }
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
