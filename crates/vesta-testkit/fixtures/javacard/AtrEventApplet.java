package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class AtrEventApplet extends Applet implements ToolkitInterface {
    private short history;
    private byte deliveries;
    private byte marker;

    private AtrEventApplet(byte[] installData, short installOffset) {
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        subscribe();
    }
    public static void install(byte[] args, short offset, byte length) {
        new AtrEventApplet(args, offset);
    }
    private void subscribe() {
        short[] events = {ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_ATR, ToolkitConstants.EVENT_PROFILE_DOWNLOAD};
        ToolkitRegistrySystem.getEntry().setEventList(events, (short)0, (short)2);
    }
    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        if (caller != null || parameter != 1) return null;
        return this;
    }
    public void processToolkit(short event) {
        history = (short)((history << 8) | event);
        deliveries++;
        if (event == ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_ATR && marker == (byte)0x93)
            ISOException.throwIt((short)0x9300);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        ToolkitRegistry registry = ToolkitRegistrySystem.getEntry();
        switch (b[1]) {
            case 0x40:
                Util.setShort(b, (short)0, history);
                b[2] = deliveries;
                b[3] = marker;
                b[4] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_ATR) ? 1 : 0);
                b[5] = (byte)(registry.isEventSet(ToolkitConstants.EVENT_PROFILE_DOWNLOAD) ? 1 : 0);
                apdu.setOutgoingAndSend((short)0, (short)6);
                return;
            case 0x41:
                history = 0;
                deliveries = 0;
                marker = b[2];
                return;
            case 0x42:
                registry.clearEvent(ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_ATR);
                return;
            case 0x43:
                subscribe();
                return;
            case 0x44:
                JCSystem.beginTransaction();
                registry.clearEvent(ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_ATR);
                JCSystem.abortTransaction();
                return;
            default:
                ISOException.throwIt((short)0x6d00);
        }
    }
}
