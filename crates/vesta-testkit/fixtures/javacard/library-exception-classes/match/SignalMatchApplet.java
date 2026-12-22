package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import vesta.base.Signal;

public final class SignalMatchApplet extends Applet {
    public static void install(byte[] data, short offset, byte length) {
        new SignalMatchApplet().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte divisor = buffer[ISO7816.OFFSET_P1];
        byte operation = buffer[ISO7816.OFFSET_INS];
        if (operation == 0x42 || operation == 0x43) {
            Object array = operation == 0x42 ? new ArithmeticException[1] : new Signal[1];
            buffer[0] = (byte)(array instanceof Signal[] ? 1 : 0);
            buffer[1] = (byte)(array instanceof RuntimeException[] ? 1 : 0);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        try {
            if (operation == 0x41) throw new Signal((short)42);
            buffer[0] = (byte)(12 / divisor);
            buffer[1] = 0;
        } catch (RuntimeException caught) {
            buffer[0] = (byte)(caught instanceof Signal ? 1 : 0);
            try {
                throw caught;
            } catch (Signal imported) {
                buffer[1] = 1;
            } catch (ArithmeticException arithmetic) {
                buffer[1] = 2;
            }
        }
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
