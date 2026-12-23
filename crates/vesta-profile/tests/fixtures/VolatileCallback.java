package vesta.volcallback;

import javacard.framework.*;
import uicc.system.UICCPlatform;
import uicc.toolkit.*;

public final class VolatileCallback extends Applet implements ToolkitInterface {
    private short observed;
    private byte prior;

    public static void install(byte[] params, short off, byte len) {
        VolatileCallback a = new VolatileCallback();
        a.register(params, (short)(off + 1), params[off]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (client == null && parameter == 1) return this;
        return null;
    }

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD) {
            byte[] scratch = UICCPlatform.getTheVolatileByteArray();
            observed = (short)scratch.length;
            prior = scratch[0];
            scratch[0] = 42;
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] == 0x41) {
            b[0] = prior;
            apdu.setOutgoingAndSend((short)0, (short)1);
            return;
        }
        Util.setShort(b, (short)0, observed);
        Util.setShort(b, (short)2, (short)UICCPlatform.getTheVolatileByteArray().length);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
