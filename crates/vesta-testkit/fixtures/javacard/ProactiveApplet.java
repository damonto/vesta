package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class ProactiveApplet extends Applet implements ToolkitInterface {
    private byte calls, completions, result, responseResult;
    private boolean armed, encapsulated;

    public static void install(byte[] args, short offset, byte length) {
        new ProactiveApplet().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    private byte display(byte marker) {
        byte[] text = {marker};
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.initDisplayText((byte)0, (byte)4, text, (short)0, (short)1);
        byte general = command.send();
        responseResult = ProactiveResponseHandlerSystem.getTheHandler().getGeneralResult();
        return (byte)(general + marker);
    }

    private byte displayOnClient() {
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.init((byte)0x72, (byte)0, (byte)0x35);
        command.appendTLV((byte)0x81, (byte)7, (short)0x2100);
        command.appendTLV((byte)0x82, (short)0x8102);
        command.appendTLV((byte)0x8d, (short)0x0458);
        byte general = command.send();
        ProactiveResponseHandler reply = ProactiveResponseHandlerSystem.getTheHandler();
        reply.findTLV((byte)3, (byte)2);
        responseResult = reply.getValueByte((short)0);
        return general;
    }

    public void processToolkit(short event) {
        if (!armed) return;
        armed = false;
        calls++;
        result = encapsulated ? displayOnClient() : display((byte)'A');
        completions++;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                b[0] = calls;
                b[1] = completions;
                b[2] = result;
                b[3] = responseResult;
                apdu.setOutgoingAndSend((short)0, (short)4);
                return;
            case 0x41:
                armed = true;
                encapsulated = b[2] == 1;
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
