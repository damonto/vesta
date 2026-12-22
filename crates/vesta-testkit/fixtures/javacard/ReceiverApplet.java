package vesta.demo;

import javacard.framework.*;
import uicc.toolkit.*;

final class Receiver implements ToolkitInterface {
    private short count;

    public void processToolkit(short event) {
        if (event == ToolkitConstants.EVENT_PROFILE_DOWNLOAD)
            ReceiverApplet.published = ++count;
    }
}

public final class ReceiverApplet extends Applet {
    static short published;
    private byte lookups;

    private ReceiverApplet(byte[] installData, short installOffset) {
        register(installData, (short)(installOffset + 1), installData[installOffset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }
    public static void install(byte[] args, short offset, byte length) {
        new ReceiverApplet(args, offset);
    }
    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (client != null || parameter != 1) return null;
        ++lookups;
        return new Receiver();
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        if (b[1] != 0x40) ISOException.throwIt((short)0x6d00);
        b[0] = lookups;
        Util.setShort(b, (short)1, published);
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}
