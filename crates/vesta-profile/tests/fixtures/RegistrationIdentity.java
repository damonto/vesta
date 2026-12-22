package vesta.demo;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.JCSystem;

public final class RegistrationIdentity extends Applet {
    private byte classMatched;
    private byte proposedMatched;

    public static void install(byte[] p, short off, byte len) {
        RegistrationIdentity app = new RegistrationIdentity();
        app.register();
        AID registered = JCSystem.getAID();
        byte proposedLength = p[off];
        off++;
        if (registered == JCSystem.lookupAID(p, off, (byte)(proposedLength - 1)))
            app.classMatched = 1;
        if (registered == JCSystem.lookupAID(p, off, proposedLength))
            app.proposedMatched = 1;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        buffer[0] = classMatched;
        buffer[1] = proposedMatched;
        byte len = JCSystem.getAID().getBytes(buffer, (short)2);
        apdu.setOutgoingAndSend((short)0, (short)(2 + len));
    }
}
