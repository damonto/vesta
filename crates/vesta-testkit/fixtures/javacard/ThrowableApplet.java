package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;

public final class ThrowableApplet extends Applet {
    private Throwable saved;

    public static void install(byte[] parameters, short offset, byte length) {
        new ThrowableApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        if (buffer[1] == 0x40) saved = new Throwable();
        try {
            throw saved;
        } catch (NullPointerException expected) {
            buffer[0] = 0;
        } catch (Exception other) {
            buffer[0] = 3;
        } catch (Throwable caught) {
            buffer[0] = (byte)(caught == saved ? 1 : 2);
        }
        command.setOutgoingAndSend((short)0, (short)1);
    }
}
