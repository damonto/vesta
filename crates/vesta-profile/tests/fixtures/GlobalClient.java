package vesta.client;

import javacard.framework.*;
import org.globalplatform.*;

public final class GlobalClient extends Applet {
    public static void install(byte[] data, short offset, byte length) {
        new GlobalClient().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        GlobalService service = GPSystem.getService(null, (short)0x0211);
        if (service == null) ISOException.throwIt((short)0x6A88);
        GPRegistryEntry caller = GPSystem.getRegistryEntry(null);
        if (service.getServiceInterface(caller, (short)0x0211, null, (short)0, (short)0) == null)
            ISOException.throwIt((short)0x6985);
    }
}
