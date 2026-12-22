package vesta.demo;

import javacard.framework.*;
import sim.toolkit.*;

public final class SimSelectionApplet extends Applet implements ToolkitInterface {
    private byte selections;
    private byte profileSelection;

    public static void install(byte[] data, short offset, byte length) {
        new SimSelectionApplet().register(data, (short)(offset + 1), data[offset]);
        ToolkitRegistry registry = ToolkitRegistry.getEntry();
        registry.setEvent(ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_SELECT);
        registry.setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(byte event) {
        if (event == ToolkitConstants.EVENT_FIRST_COMMAND_AFTER_SELECT) selections++;
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD) profileSelection = selections;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        data[0] = selections;
        data[1] = profileSelection;
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
