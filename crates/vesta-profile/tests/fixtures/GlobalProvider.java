package vesta.services;

import javacard.framework.*;
import org.globalplatform.*;

public final class GlobalProvider extends Applet implements GlobalService {
    public static void install(byte[] data, short offset, byte length) {
        new GlobalProvider().register(data, (short)(offset + 1), data[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return parameter == GPSystem.GLOBAL_SERVICE_IDENTIFIER ? this : null;
    }

    public Shareable getServiceInterface(GPRegistryEntry caller, short name, byte[] data, short off, short len) {
        if (caller == null || name != (short)0x0211) ISOException.throwIt((short)0x6A88);
        return this;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        short name = Util.getShort(data, ISO7816.OFFSET_P1);
        GPRegistryEntry entry = GPSystem.getRegistryEntry(null);
        switch (data[ISO7816.OFFSET_INS]) {
        case 1: entry.registerService(name); break;
        case 2: entry.deregisterService(name); break;
        case 3:
            JCSystem.beginTransaction();
            entry.deregisterService(name);
            JCSystem.abortTransaction();
            break;
        case 4:
        case 5:
            AID provider = null;
            if (data[ISO7816.OFFSET_INS] == 5) {
                byte len = (byte)apdu.setIncomingAndReceive();
                provider = JCSystem.lookupAID(data, ISO7816.OFFSET_CDATA, len);
                if (provider == null) ISOException.throwIt((short)0x6A82);
            }
            GlobalService service = GPSystem.getService(provider, name);
            if (service == null) ISOException.throwIt((short)0x6A88);
            if (service.getServiceInterface(entry, (short)0x0211, null, (short)0, (short)0) == null)
                ISOException.throwIt((short)0x6985);
            break;
        }
    }
}
