package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;
import vesta.base.Signal;

public final class RemoteFailure extends Applet implements Failure {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private RemoteFailure() {
        CardRemoteObject.export(this);
        dispatcher.addService(new RMIService(this), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new RemoteFailure().register();
    }

    public void process(APDU apdu) {
        dispatcher.process(apdu);
    }

    public void fail() {
        throw new Signal((short)42);
    }
}
