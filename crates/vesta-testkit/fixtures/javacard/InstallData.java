package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;

public final class InstallData extends Applet {
    private byte[] installation;

    public static void install(byte[] buffer, short offset, byte length) {
        InstallData app = new InstallData();
        app.installation = new byte[length];
        Util.arrayCopy(buffer, offset, app.installation, (short)0, length);
        app.register(buffer, (short)(offset + 1), buffer[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        short length = (short)installation.length;
        Util.arrayCopy(installation, (short)0, apdu.getBuffer(), (short)0, length);
        apdu.setOutgoingAndSend((short)0, length);
    }
}
