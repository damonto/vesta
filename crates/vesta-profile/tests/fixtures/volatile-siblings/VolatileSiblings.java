package vesta.volsiblings;

import javacard.framework.*;
import uicc.system.UICCPlatform;
import vesta.scratchapi.Relay;

public final class VolatileSiblings extends Applet implements Relay {
    public static void install(byte[] p, short o, byte n) {
        new VolatileSiblings().register(p, (short)(o + 1), p[o]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte p) {
        return this;
    }

    public byte[] exchange(byte[] previous) {
        byte[] scratch = UICCPlatform.getTheVolatileByteArray();
        if (previous != null && (previous != scratch || scratch[0] != 19)) {
            ISOException.throwIt((short)0x6201);
        }
        scratch[0] = 42;
        return scratch;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] command = apdu.getBuffer();
        byte len = (byte)apdu.setIncomingAndReceive();
        AID aid = JCSystem.lookupAID(command, (short)5, len);
        Relay peer = (Relay)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0);
        byte[] previous = null;
        if (command[2] != 0) {
            previous = UICCPlatform.getTheVolatileByteArray();
            previous[0] = 19;
        }
        byte[] returned = peer.exchange(command[2] == 1 ? previous : null);
        byte[] scratch = UICCPlatform.getTheVolatileByteArray();
        if (returned != scratch) ISOException.throwIt((short)0x6202);
        command[0] = scratch[0];
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
