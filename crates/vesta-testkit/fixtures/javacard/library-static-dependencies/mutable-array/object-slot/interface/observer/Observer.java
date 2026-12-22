package vesta.observer;

import javacard.framework.*;
import vesta.arithmetic.Arithmetic;
import vesta.arithmetic.Reading;

public final class Observer extends Applet {
    public static void install(byte[] parameters, short offset, byte length) {
        new Observer().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        short result;
        try {
            if (buffer[1] == 0x40) {
                Arithmetic.state = new Arithmetic((short)17);
            }
            if (buffer[1] == 0x42) {
                Object object = Arithmetic.state;
                result = (short)(object instanceof Reading ? 1 : 0);
            } else {
                result = Arithmetic.state.read();
            }
        } catch (SecurityException denied) {
            result = -1;
        }
        Util.setShort(buffer, (short)0, result);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
