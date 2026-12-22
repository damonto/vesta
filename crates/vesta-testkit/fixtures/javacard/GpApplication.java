package vesta.demo;

import javacard.framework.*;
import org.globalplatform.Application;

public final class GpApplication extends Applet implements Application {
    private byte state;

    public static void install(byte[] params, short offset, byte length) {
        new GpApplication().register(params, (short)(offset + 1), params[offset]);
    }

    public void processData(byte[] data, short offset, short length) {
        state = (byte)(state + state + length);
        for (short i = 0; i < length; i++) {
            state += data[(short)(offset + i)];
        }
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        command.getBuffer()[0] = state;
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
