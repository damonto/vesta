package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class PriorityApplet extends Applet implements ToolkitInterface {
    private static byte installed;
    private static short trace;
    private byte instance;

    private PriorityApplet(byte[] installData, short installOffset) {
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        instance = ++installed;
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public static void install(byte[] args, short offset, byte length) {
        new PriorityApplet(args, offset);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD)
            trace = (short)((trace << 4) | instance);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                Util.setShort(b, (short)0, trace);
                apdu.setOutgoingAndSend((short)0, (short)2);
                return;
            case 0x41:
                trace = 0;
                return;
            default:
                ISOException.throwIt((short)0x6d00);
        }
    }
}
