package vesta.demo;

import java.io.IOException;
import java.rmi.RemoteException;
import javacard.framework.*;

public final class RemoteExceptionApplet extends Applet {
    private final RemoteException saved = new RemoteException();

    public static void install(byte[] b, short off, byte len) {
        new RemoteExceptionApplet().register(b, (short)(off + 1), b[off]);
    }

    private void raise(boolean useSaved) throws RemoteException {
        if (useSaved) throw saved;
        throw new RemoteException();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        boolean useSaved = apdu.getBuffer()[2] == 1;
        try {
            raise(useSaved);
        } catch (IOException e) {
            if (!(e instanceof RemoteException)) ISOException.throwIt((short)0x6f01);
            if ((e == saved) != useSaved) ISOException.throwIt((short)0x6f02);
            ISOException.throwIt((short)(useSaved ? 0x6281 : 0x6282));
        }
    }
}
