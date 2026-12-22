package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class ServiceApplet extends Applet implements ToolkitInterface {
    private byte service, qualifier, calls, lastId, result;
    private boolean pending;

    public static void install(byte[] args, short offset, byte length) {
        new ServiceApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION) {
            EnvelopeHandler env = EnvelopeHandlerSystem.getTheHandler();
            env.findTLV((byte)0x41, (byte)1);
            lastId = env.getValueByte((short)1);
            calls++;
        }
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD && pending) {
            pending = false;
            ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
            command.init((byte)0x47, qualifier, (byte)0x82);
            command.appendTLV((byte)0xc1, (byte)3, (short)(service << 8));
            try {
                result = command.send();
            } catch (ToolkitException e) {
                result = (byte)(0x80 | e.getReason());
            }
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        try {
            switch (b[1]) {
            case 0x40:
                b[0] = registry.allocateServiceIdentifier();
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            case 0x41:
                registry.releaseServiceIdentifier(b[2]);
                return;
            case 0x42:
                JCSystem.beginTransaction();
                registry.releaseServiceIdentifier(b[2]);
                JCSystem.abortTransaction();
                return;
            case 0x43:
                service = b[2];
                qualifier = b[3];
                pending = true;
                registry.setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
                return;
            case 0x44:
                b[0] = calls;
                b[1] = lastId;
                b[2] = result;
                b[3] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_EVENT_DOWNLOAD_LOCAL_CONNECTION) ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
