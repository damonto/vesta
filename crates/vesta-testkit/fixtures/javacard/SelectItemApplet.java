package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class SelectItemApplet extends Applet implements ToolkitInterface {
    private final byte[] report = new byte[6];

    public static void install(byte[] data, short offset, byte length) {
        new SelectItemApplet().register(data, (short)(offset + 1), data[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.init((byte)0x24, (byte)0, (byte)0x82);
        command.appendTLV((byte)0x85, (byte)'?');
        command.appendTLV((byte)0x8f, (short)0x0141);
        command.appendTLV((byte)0x8f, (short)0x8142);
        report[0] = command.send();
        ProactiveResponseHandler response = ProactiveResponseHandlerSystem.getTheHandler();
        response.getGeneralResult(); // Select the Result TLV before looking for the Item Identifier.
        try {
            Util.setShort(report, (short)1, response.getItemIdentifier());
        } catch (ToolkitException e) {
            report[3] = (byte)e.getReason();
        }
        try {
            report[4] = (byte)response.getValueLength();
        } catch (ToolkitException e) {
            report[5] = (byte)e.getReason();
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (apdu.getBuffer()[1] != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        Util.arrayCopyNonAtomic(report, (short)0, apdu.getBuffer(), (short)0, (short)6);
        apdu.setOutgoingAndSend((short)0, (short)6);
    }
}
