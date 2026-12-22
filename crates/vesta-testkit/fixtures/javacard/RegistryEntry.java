package vesta.demo;

import javacard.framework.*;
import org.globalplatform.GPRegistryEntry;
import org.globalplatform.GPSystem;

public final class RegistryEntry extends Applet implements RegistryProbe {
    private byte[] privileges = { 0x55, 0x55, 0x55 };

    public Shareable getShareableInterfaceObject(AID client, byte parameter) { return this; }

    public short probe(byte action) {
        if (action == 1) {
            return GPSystem.getRegistryEntry(null).getPrivileges(privileges, (short)0);
        }
        if (action == 2) {
            return GPSystem.getSecureChannel().wrap(privileges, (short)0, (short)3);
        }
        return privileges[0];
    }

    private GPRegistryEntry cached;

    public static void install(byte[] args, short offset, byte length) {
        new RegistryEntry().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] out = apdu.getBuffer();
        GPRegistryEntry self = GPSystem.getRegistryEntry(null);
        if (cached == null) cached = self;
        if (self == null || self != cached || self != GPSystem.getRegistryEntry(JCSystem.getAID()))
            ISOException.throwIt((short)0x6A80);
        if (self.getAID() != JCSystem.getAID()) ISOException.throwIt((short)0x6A81);
        if (out[2] == 1) {
            byte len = (byte)apdu.setIncomingAndReceive();
            AID other = JCSystem.lookupAID(out, ISO7816.OFFSET_CDATA, len);
            if (other == null || GPSystem.getRegistryEntry(other) != null)
                ISOException.throwIt((short)0x6A82);
        }
        if (out[2] == 2) self.registerService((short)0x0211);
        if (out[2] == 3) {
            try {
                self.getPrivileges(null, (short)0);
            } catch (NullPointerException expected) {
                ISOException.throwIt((short)0x6201);
            }
        }
        if (out[2] == 4) {
            JCSystem.beginTransaction();
            if (!self.setState((byte)0x80) || self.getState() != (byte)0x87)
                ISOException.throwIt((short)0x6A83);
            JCSystem.abortTransaction();
            if (self.getState() != 7) ISOException.throwIt((short)0x6A84);
        }
        if (out[2] == 5 && (!self.setState((byte)0x80) || !self.setState((byte)0)))
            ISOException.throwIt((short)0x6A85);
        if (out[2] == 6 && self.isAssociated(JCSystem.getAID()))
            ISOException.throwIt((short)0x6A86);
        if (out[2] == 7) self.deregisterService((short)0x0211);
        if (out[2] == 8) {
            byte len = (byte)apdu.setIncomingAndReceive();
            if (!self.isAssociated(new AID(out, ISO7816.OFFSET_CDATA, len)))
                ISOException.throwIt((short)0x6A87);
        }
        if (out[2] == 9) {
            byte len = (byte)apdu.setIncomingAndReceive();
            AID server = JCSystem.lookupAID(out, ISO7816.OFFSET_CDATA, len);
            RegistryProbe peer = (RegistryProbe)JCSystem.getAppletShareableInterfaceObject(server, (byte)0);
            if (peer == null || peer.probe((byte)0) != 0x55) ISOException.throwIt((short)0x6A88);
            JCSystem.beginTransaction();
            if (peer.probe((byte)1) != 3 || peer.probe((byte)0) != 0 || peer.probe((byte)2) != 1)
                ISOException.throwIt((short)0x6A89);
            JCSystem.abortTransaction();
            if (peer.probe((byte)0) != 0x55) ISOException.throwIt((short)0x6A8A);
        }
        short end = self.getPrivileges(out, (short)1);
        out[0] = self.getState();
        out[end++] = (byte)(self.isPrivileged((byte)0) ? 1 : 0);
        apdu.setOutgoingAndSend((short)0, end);
    }
}
