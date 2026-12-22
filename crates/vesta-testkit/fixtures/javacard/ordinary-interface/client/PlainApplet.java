package vesta.plain;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.ordinary.Counter;

final class LocalCounter implements Counter {
    public byte[] echo(byte[] data) { return data; }
    public short increment(short value) { return (short)(value + 1); }
}

public final class PlainApplet extends Applet {
    private Counter receiver;

    private PlainApplet() { receiver = new LocalCounter(); }
    public static void install(byte[] data, short offset, byte length) {
        new PlainApplet().register(data, (short)(offset + 1), data[offset]);
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        byte[] local = new byte[1];
        if (receiver.echo(local) != local) return;
        Util.setShort(b, (short)0, receiver.increment(b[2]));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
