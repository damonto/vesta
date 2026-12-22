package vesta.privateclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import vesta.tokens.Token;

public final class PrivateClient extends Applet {
    private Object[] saved;

    public static void install(byte[] params, short off, byte len) {
        new PrivateClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x40) saved = new Token[Token.capacity()];
        buffer[0] = (byte)(saved instanceof Token[] ? 1 : 0);
        buffer[1] = (byte)(saved == null ? 0 : saved.length);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
