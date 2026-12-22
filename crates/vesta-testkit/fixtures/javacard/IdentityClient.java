package vesta.client;

import javacard.framework.*;
import vesta.peer.PeerIdentity;
import javacardx.security.SensitiveResult;

public final class IdentityClient extends Applet implements Shareable {
    private AID channelServer;
    private short deselectionChannels;

    public void deselect() {
        if (channelServer != null) {
            PeerIdentity server = (PeerIdentity)JCSystem.getAppletShareableInterfaceObject(channelServer, (byte)0);
            deselectionChannels = server.channels();
        }
    }

    public static void install(byte[] params, short offset, byte length) {
        new IdentityClient().register(params, (short)(offset + 1), params[offset]);
        short privileges = (short)(offset + 1 + params[offset]);
        short paramLength = (short)(privileges + 1 + params[privileges]);
        if (params[paramLength] == 8) {
            AID owner = JCSystem.lookupAID(params, (short)(paramLength + 1), (byte)7);
            PeerIdentity server = (PeerIdentity)JCSystem.getAppletShareableInterfaceObject(owner, (byte)4);
            if (server.sharedValue((short)0, false) != 0) ISOException.throwIt((short)0x6984);
            JCSystem.beginTransaction();
            server.sharedValue((short)7, true);
            JCSystem.commitTransaction();
            if (params[(short)(paramLength + 8)] != 0) ISOException.throwIt((short)0x6984);
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (apdu.setIncomingAndReceive() != 14) ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        AID left = new AID(buffer, ISO7816.OFFSET_CDATA, (byte)7);
        AID right = new AID(buffer, (short)(ISO7816.OFFSET_CDATA + 7), (byte)7);
        PeerIdentity a = (PeerIdentity)JCSystem.getAppletShareableInterfaceObject(left, (byte)0);
        PeerIdentity b = (PeerIdentity)JCSystem.getAppletShareableInterfaceObject(right, (byte)0);
        if (buffer[ISO7816.OFFSET_P1] == 9) {
            short old = a.sharedValue((short)0, false);
            JCSystem.beginTransaction();
            short before = JCSystem.getUnusedCommitCapacity();
            a.sharedValue((short)(old + 1), true);
            short after = JCSystem.getUnusedCommitCapacity();
            b.sharedValue((short)(old + 2), true);
            if (after >= before || JCSystem.getUnusedCommitCapacity() != after
                    || a.sharedValue((short)0, false) != (short)(old + 2))
                ISOException.throwIt((short)0x6984);
            JCSystem.abortTransaction();
            if (b.sharedValue((short)0, false) != old) ISOException.throwIt((short)0x6984);
            JCSystem.beginTransaction();
            a.sharedValue((short)0x1234, true);
            JCSystem.commitTransaction();
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 10) {
            Util.setShort(buffer, (short)0, b.sharedValue((short)0, false));
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 8) {
            try {
                if (Resources.getResources().getSize((short)42) != 5
                        || a.resourceSize((short)42) != 4 || a.resourceSize((short)99) != -1)
                    ISOException.throwIt((short)0x6984);
            } catch (java.io.IOException missing) {
                ISOException.throwIt((short)0x6984);
            }
            if (a.transport((byte)0) != APDU.getProtocol()
                    || a.transport((byte)1) != APDU.getInBlockSize()
                    || a.transport((byte)2) != APDU.getOutBlockSize()
                    || a.inspectCla((byte)0x7f) != (short)0x0713
                    || a.inspectCla((byte)0x81) != 1
                    || a.inspectCla((byte)0xff) != ISO7816.SW_CLA_NOT_SUPPORTED
                    || !a.checksPinAndBcd()
                    || !a.checksOwnArrays()
                    || !a.checksOwnNumber()
                    || !a.seesActiveClient(JCSystem.getAID())
                    || a.canReadSelection()
                    || a.durationWidth() != 3)
                ISOException.throwIt((short)0x6984);
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 6) {
            channelServer = left;
            Util.setShort(buffer, (short)0, a.channels());
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 7) {
            Util.setShort(buffer, (short)0, deselectionChannels);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 5) {
            // b is local to B but a foreign reference to A.
            b.checkResult((byte)0, b);
            SensitiveResult.assertEquals(b);
            a.checkResult((byte)1, b);
            SensitiveResult.assertTrue();
            JCSystem.getAID();
            if (JCSystem.getAppletShareableInterfaceObject(left, (byte)2) != a)
                ISOException.throwIt((short)0x6984);
            a.checkResult((byte)2, a);
            try {
                SensitiveResult.assertEquals(a);
                ISOException.throwIt((short)0x6984);
            } catch (SecurityException expected) {}
        }
        if (buffer[ISO7816.OFFSET_P1] == 4) {
            if (a != null || b != null) ISOException.throwIt((short)0x6984);
            return;
        }
        if (buffer[ISO7816.OFFSET_P1] == 3
                && JCSystem.getAppletShareableInterfaceObject(left, (byte)1) != null)
            ISOException.throwIt((short)0x6984);
        if (buffer[ISO7816.OFFSET_P1] == 1) a.tryUnsupported();
        if (buffer[ISO7816.OFFSET_P1] == 2) {
            JCSystem.beginTransaction();
            short before = JCSystem.getUnusedCommitCapacity();
            short after = a.capacityAfterWrite((short)1);
            boolean consistent = after < before && after == JCSystem.getUnusedCommitCapacity()
                && a.capacityAfterWrite((short)2) == after && a.value() == 2;
            JCSystem.abortTransaction();
            if (!consistent) ISOException.throwIt((short)0x6984);
        }
        if (a.value() != 0) ISOException.throwIt((short)0x6984);
        if (JCSystem.isTransient(a) != JCSystem.NOT_A_TRANSIENT_OBJECT
                || a == null || b == null || a == b || !a.isSelf(a) || a.isSelf(b)
                || a.echo(a) != a || a.echo(b) != b || a.echo(null) != null
                || a.echoShareable(this) != this || a.echoShareable(b) != b
                || a.echoAid(JCSystem.getAID()) != JCSystem.getAID())
            ISOException.throwIt((short)0x6984);
    }
}
