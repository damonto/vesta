package vesta.client;

import javacard.framework.*;
import uicc.toolkit.*;
import vesta.demo.ExportedCounter;

public final class SuspendedCounterClient extends Applet implements ToolkitInterface {
    private AID server;
    private short result;

    public static void install(byte[] args, short offset, byte length) {
        new SuspendedCounterClient().register(args, (short)(offset + 1), args[offset]);
        ToolkitRegistrySystem.getEntry().setEvent(ToolkitConstants.EVENT_PROFILE_DOWNLOAD);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return caller == null && parameter == 1 ? this : null;
    }

    public void processToolkit(short event) {
        ExportedCounter counter = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
        if (counter == null) return;
        byte[] text = {(byte)'A'};
        ProactiveHandler command = ProactiveHandlerSystem.getTheHandler();
        command.initDisplayText((byte)0, (byte)4, text, (short)0, (short)1);
        command.send();
        result = counter.add((short)1);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_INS] == 0x40) {
            byte n = (byte)apdu.setIncomingAndReceive();
            server = JCSystem.lookupAID(buf, ISO7816.OFFSET_CDATA, n);
        } else if (buf[ISO7816.OFFSET_INS] == 0x41) {
            Util.setShort(buf, (short)0, result);
            apdu.setOutgoingAndSend((short)0, (short)2);
        } else ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
}
