package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

public final class MmsApplet extends Applet implements ToolkitInterface {
    private byte request;
    private byte result;

    public static void install(byte[] args, short offset, byte length) {
        new MmsApplet().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        byte kind = request;
        if (kind == 0) return;
        request = 0;
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.init(kind, (byte)0, (byte)0x82);
        if (kind == (byte)0x60) {
            byte[] uri = {'h','t','t','p',':','/','/','m','m','s','c','.','e','x','a','m','p','l','e','/','1'};
            command.appendTLV((byte)0xea, uri, (short)0, (short)uri.length);
        }
        byte[] path = {1,0x3f,0,0x7f,0x10,0x5f,0x3b,0x4f,0x48};
        command.appendTLV((byte)0x92, path, (short)0, (short)path.length);
        if (kind == (byte)0x60) {
            command.appendTLV((byte)0xee, (byte)0x81);
        }
        command.appendTLV((byte)0xeb, (byte)1);
        result = command.send();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
            case 0x40:
                request = b[2];
                return;
            case 0x41:
                b[0] = result;
                apdu.setOutgoingAndSend((short)0, (short)1);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
