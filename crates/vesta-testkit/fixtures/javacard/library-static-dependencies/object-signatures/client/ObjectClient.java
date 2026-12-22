package vesta.client;

import javacard.framework.APDU;
import javacard.framework.Applet;
import vesta.bridge.Relay;

public final class ObjectClient extends Applet {
    private final byte[] marker = new byte[1];
    private final Object[] array = new Object[1];
    private Object saved;
    private Object[] returned;

    public static void install(byte[] params, short off, byte len) {
        new ObjectClient().register(params, (short)(off + 1), params[off]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        if (buffer[1] == 0x43) {
            Object[] exceptions = new RuntimeException[1];
            RuntimeException signal = new RuntimeException();
            Relay.put(exceptions, signal);
            try {
                Relay.put(exceptions, marker);
                buffer[0] = 0;
            } catch (ArrayStoreException expected) {
                buffer[0] = 1;
            }
            buffer[1] = (byte)(exceptions[0] == signal ? 1 : 0);
        } else if (buffer[1] == 0x42) {
            buffer[0] = (byte)(Relay.echo(null) == null ? 1 : 0);
            buffer[1] = (byte)(Relay.put(null, null) == null ? 1 : 0);
        } else {
            if (buffer[1] == 0x40) {
                saved = Relay.echo(marker);
                returned = Relay.put(array, saved);
                marker[0]++;
            }
            byte flags = 0;
            if (saved == marker) flags |= 1;
            if (returned == array) flags |= 2;
            if (array[0] == marker) flags |= 4;
            buffer[0] = flags;
            buffer[1] = marker[0];
        }
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
