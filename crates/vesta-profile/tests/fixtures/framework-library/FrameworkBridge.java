package vesta.frameworkbridge;

import javacard.framework.*;
import vesta.frameworklib.FrameworkCalls;

public final class FrameworkBridge {
    private FrameworkBridge() {}

    public static void reply(APDU apdu, short value) {
        FrameworkCalls.reply(apdu, value);
    }

    public static short catchMarker(FrameworkCalls.Marker error) {
        return FrameworkCalls.catchLocal(error);
    }

    public static short checkArray() {
        Object[] errors = FrameworkCalls.errors();
        return errors instanceof ISOException[] ? (short)errors.length : (short)0;
    }
}
