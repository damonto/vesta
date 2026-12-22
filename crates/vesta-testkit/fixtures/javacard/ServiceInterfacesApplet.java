package vesta.demo;

import javacard.framework.*;
import javacard.framework.service.*;

public final class ServiceInterfacesApplet extends Applet {
    private final Worker worker = new Worker();

    public static void install(byte[] args, short offset, byte length) {
        new ServiceInterfacesApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        Service service = worker;
        if (!service.processDataIn(apdu) || !service.processCommand(apdu) || !service.processDataOut(apdu))
            ISOException.throwIt((short)0x6f01);
        SecurityService security = worker;
        RemoteService remote = worker;
        if (!remote.processDataOut(apdu)) ISOException.throwIt((short)0x6f02);
        b[8] = (byte)(security.isAuthenticated(b[2]) ? 1 : 0);
        b[9] = (byte)(security.isChannelSecure(b[3]) ? 1 : 0);
        b[10] = (byte)(security.isCommandSecure(b[3]) ? 1 : 0);
        apdu.setOutgoingAndSend((short)5, (short)6);
    }
}

final class Worker implements SecurityService, RemoteService {
    public boolean isAuthenticated(short principal) {
        return principal == PRINCIPAL_CARDHOLDER;
    }
    public boolean isChannelSecure(byte property) {
        return property == PROPERTY_INPUT_INTEGRITY;
    }
    public boolean isCommandSecure(byte property) {
        return property == PROPERTY_OUTPUT_INTEGRITY;
    }
    public boolean processDataIn(APDU apdu) {
        apdu.getBuffer()[5] = 11;
        return true;
    }
    public boolean processCommand(APDU apdu) {
        apdu.getBuffer()[6] = 22;
        return true;
    }
    public boolean processDataOut(APDU apdu) {
        apdu.getBuffer()[7] = 33;
        return true;
    }
}
