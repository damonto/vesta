package vesta.demo;

import java.rmi.RemoteException;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;

final class LocalChecked extends Exception {}

public final class RemoteExceptionJoin extends Applet {
    public static void install(byte[] data, short offset, byte length) {
        new RemoteExceptionJoin().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Exception chosen = buffer[ISO7816.OFFSET_P1] == 0
                ? new RemoteException() : new LocalChecked();
        try {
            throw chosen;
        } catch (RemoteException remote) {
            buffer[0] = 1;
            buffer[1] = (byte)(remote == chosen ? 1 : 0);
        } catch (Exception other) {
            buffer[0] = (byte)(other instanceof LocalChecked ? 2 : 0);
            buffer[1] = (byte)(other == chosen ? 1 : 0);
        }
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
