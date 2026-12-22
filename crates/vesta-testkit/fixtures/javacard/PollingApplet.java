package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class PollingApplet extends Applet implements ToolkitInterface {
    private short calls;
    private short observed;

    public static void install(byte[] args, short offset, byte length) {
        new PollingApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_STATUS_COMMAND) {
            observed = ToolkitRegistrySystem.getEntry().getPollInterval();
            calls++;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        try {
            switch (b[1]) {
                case 0x40:
                    Util.setShort(b, (short)0, registry.getPollInterval());
                    Util.setShort(b, (short)2, calls);
                    Util.setShort(b, (short)4, observed);
                    b[6] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_STATUS_COMMAND) ? 1 : 0);
                    apdu.setOutgoingAndSend((short)0, (short)7);
                    return;
                case 0x41:
                    registry.requestPollInterval(Util.getShort(b, (short)2));
                    return;
                case 0x42:
                    JCSystem.beginTransaction();
                    registry.requestPollInterval(Util.getShort(b, (short)2));
                    JCSystem.abortTransaction();
                    return;
                case 0x45:
                    calls = 0;
                    observed = 0;
                    return;
                case 0x44:
                    registry.setEvent(ToolkitConstants.EVENT_EVENT_DOWNLOAD_USER_ACTIVITY);
                    return;
                case 0x43:
                    registry.setEvent(ToolkitConstants.EVENT_STATUS_COMMAND);
                    return;
                default:
                    ISOException.throwIt((short)0x6d00);
            }
        } catch (ToolkitException e) {
            ISOException.throwIt((short)(0x6f00 | e.getReason()));
        }
    }
}
