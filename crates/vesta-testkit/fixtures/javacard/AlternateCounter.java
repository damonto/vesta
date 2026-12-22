package vesta.alternate;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.Shareable;
import javacard.framework.Util;
import vesta.demo.ExportedCounter;

class Step implements ExportedCounter {
    public short add(short delta) {
        return (short)(delta + 1);
    }
}

public final class AlternateCounter extends AlternateBase {
    private final ExportedCounter step = new Step();

    public static void install(byte[] params, short offset, byte length) {
        new AlternateCounter().register(params, (short)(offset + 1), params[offset]);
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        return parameter == 5 ? this : null;
    }

    public short add(short delta) {
        return super.add((short)(delta + delta));
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] data = apdu.getBuffer();
        Util.setShort(data, (short)0, step.add(data[ISO7816.OFFSET_P1]));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
