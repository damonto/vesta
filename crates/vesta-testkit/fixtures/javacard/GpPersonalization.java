package vesta.demo;

import javacard.framework.*;
import org.globalplatform.Application;
import org.globalplatform.Personalization;

public final class GpPersonalization extends Applet implements Application, Personalization {
    private byte state;

    public static void install(byte[] params, short offset, byte length) {
        new GpPersonalization().register(params, (short)(offset + 1), params[offset]);
    }

    public void processData(byte[] data, short offset, short length) {
        if (length != 0) ISOException.throwIt((short)0x6985);
    }

    public short processData(byte[] in, short off, short len, byte[] out, short outOff) {
        state = (byte)(state + state + len);
        for (short i = 0; i < len; i++) {
            state += in[(short)(off + i)];
        }
        out[outOff] = state;
        return 1;
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        command.getBuffer()[0] = state;
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
