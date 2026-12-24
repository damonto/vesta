package vesta.compact;

import javacard.framework.*;

// compact-counter.der contains this server (PE 67, without Descriptor) and
// CompactCounterClient (PE 69, with Descriptor). Both use Converter 3.0.5 -i.
public final class CompactCounterApplet extends Applet implements CompactCounterService {
    public static void install(byte[] params, short offset, byte length) {
        new CompactCounterApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        return this;
    }

    public int add(int delta) {
        return delta + new CompactCounter().add((short)delta);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short)0, (short)add(buffer[ISO7816.OFFSET_P1]));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}

class CompactCounter {
    short add(short value) {
        return twice(value);
    }

    private static short twice(short value) {
        return (short)(value + value);
    }
}
