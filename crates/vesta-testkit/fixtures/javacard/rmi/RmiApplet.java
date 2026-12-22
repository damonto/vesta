package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class RmiApplet extends Applet {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private RmiApplet() {
        dispatcher.addService(new RMIService(new AdderImpl()), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new RmiApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        dispatcher.process(apdu);
    }
}
