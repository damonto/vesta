package vesta.étude;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class UnicodeApplet extends Applet {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private UnicodeApplet() {
        dispatcher.addService(new RMIService(new Réponse()), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new UnicodeApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        dispatcher.process(apdu);
    }
}

final class Réponse extends CardRemoteObject implements Écho {
    public short répond(short input) {
        return (short)(input + 1);
    }
}
