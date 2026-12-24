package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;
import org.globalplatform.GPSystem;
import org.globalplatform.SecureChannel;

public final class AppletChannel extends Applet implements ToolkitInterface {
    private byte observed;
    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }
    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD) {
            observed = GPSystem.getSecureChannel().getSecurityLevel();
        }
    }
    private SecureChannel channel;
    public static void install(byte[] data, short off, byte len) {
        new AppletChannel().register(data, (short)(off + 1), data[off]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (channel == null) channel = GPSystem.getSecureChannel();
        if (channel != GPSystem.getSecureChannel()) ISOException.throwIt((short)0x6F01);
        byte[] data = apdu.getBuffer();
        short count;
        short off = ISO7816.OFFSET_CDATA;
        switch (data[1]) {
        case (byte)0x4C:
            data[0] = observed;
            apdu.setOutgoingAndSend((short)0,(short)1);
            return;
        case (byte)0x40:
            data[0] = channel.getSecurityLevel();
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        case (byte)0x42:
            channel.resetSecurity();
            return;
        case (byte)0x44:
            count = apdu.setIncomingAndReceive();
            count = channel.wrap(data, off, count);
            break;
        case (byte)0x46:
            count = apdu.setIncomingAndReceive();
            count = channel.decryptData(data, off, count);
            break;
        case (byte)0x48:
            count = apdu.setIncomingAndReceive();
            count = channel.encryptData(data, off, count);
            break;
        case (byte)0x4A:
            count = apdu.setIncomingAndReceive();
            count = channel.unwrap(data, (short)0, (short)(off + count));
            off = 0;
            break;
        default:
            try {
                count = channel.processSecurity(apdu);
            } catch (ISOException e) {
                short sw = e.getReason();
                if ((sw & (short)0xff00) == (short)0x6100) {
                    apdu.setOutgoingAndSend(off, (short)256);
                }
                throw e;
            }
            break;
        }
        if (count > 0) apdu.setOutgoingAndSend(off, count);
    }
}
