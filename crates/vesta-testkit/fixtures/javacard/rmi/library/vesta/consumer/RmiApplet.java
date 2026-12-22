package vesta.consumer;

import vesta.demo.Extra;

import demo.api.Counter;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.RMIService;
import javacard.framework.service.Dispatcher;

public final class RmiApplet extends Applet {
    private final Dispatcher dispatcher = new Dispatcher((short)1);
    private RmiApplet() { dispatcher.addService(new RMIService(new CounterImpl()), Dispatcher.PROCESS_COMMAND); }
    public static void install(byte[] args, short offset, byte len) { new RmiApplet().register(args, (short)(offset + 1), args[offset]); }
    public void process(APDU apdu) { dispatcher.process(apdu); }
}

final class CounterImpl extends CardRemoteObject implements Extra {
    public Counter again() { return this; }
    public short[] echo(short[] words) { return words; }
    public byte extra() { return 42; }
    public short add(short x, short y) { return (short)(x+y); }
}
