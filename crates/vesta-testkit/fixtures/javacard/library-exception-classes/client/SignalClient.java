package vesta.client;

import javacard.framework.*;
import vesta.base.Signal;

final class Child extends Signal {
    Child() { super((short)42); }
}

public final class SignalClient extends Applet {
    private Signal saved;
    private Child child = new Child();

    public static void install(byte[] parameters, short offset, byte length) {
        new SignalClient().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x40) saved = child;
        byte result = 0;
        try {
            throw saved;
        } catch (Signal signal) {
            if (signal == child && signal instanceof Child && signal.detail == 42) result = 1;
        }
        try {
            throw new Signal((short)7);
        } catch (Child unrelated) {
            result = 0;
        } catch (RuntimeException base) {
            if (base instanceof Signal && base != saved && ((Signal)base).detail == 7) result += 2;
        }
        buffer[0] = result;
        apdu.setOutgoingAndSend((short)0, (short)1);
    }
}
