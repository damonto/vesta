package vesta.indirectclient;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.outer.Outer;
public final class IndirectClient extends Applet {
    public static void install(byte[] data, short offset, byte length) { new IndirectClient().register(data, (short)(offset + 1), data[offset]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Util.setShort(apdu.getBuffer(), (short)0, (short)Outer.make().length);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
