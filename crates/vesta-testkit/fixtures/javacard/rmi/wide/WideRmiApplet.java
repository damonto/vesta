package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class WideRmiApplet extends Applet {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private WideRmiApplet() {
        dispatcher.addService(new RMIService(new WideService()), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new WideRmiApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        dispatcher.process(apdu);
    }
}

final class WideService extends CardRemoteObject implements WideAdder {
    public boolean echo(boolean value) { return value; }
    public byte echo(byte value) { return value; }
    public boolean[] echo(boolean[] values) { return values; }
    public byte[] echo(byte[] values) { return values; }
    public short sum(byte[] a, byte[] b, byte[] c, byte[] d, byte[] e, byte[] f, byte[] g, byte[] h) {
        return (short)(a[0] + b[0] + c[0] + d[0] + e[0] + f[0] + g[0] + h[0]);
    }
    public WideAdder next(boolean present) { return present ? new WideService() : null; }
    public byte[] zeros(short count) { return new byte[count]; }

    public int[] echo(int[] words) {
        return words;
    }

    public int add(int left, short offset, int right) {
        return left + offset + right;
    }
}
