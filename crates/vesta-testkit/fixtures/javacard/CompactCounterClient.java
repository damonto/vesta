package vesta.compactclient;

import javacard.framework.*;
import vesta.compact.CompactCounterService;

public final class CompactCounterClient extends Applet {
    public static void install(byte[] params, short offset, byte length) {
        new CompactCounterClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte length = (byte)apdu.setIncomingAndReceive();
        AID server = new AID(buffer, ISO7816.OFFSET_CDATA, length);
        CompactCounterService service =
            (CompactCounterService)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
        int result = service.add(0x10000 + buffer[ISO7816.OFFSET_P1]);
        Util.setShort(buffer, (short)0, (short)(result >>> 16));
        Util.setShort(buffer, (short)2, (short)result);
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
