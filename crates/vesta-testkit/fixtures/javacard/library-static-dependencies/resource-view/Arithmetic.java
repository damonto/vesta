package vesta.arithmetic;

import java.io.IOException;
import javacard.framework.Resources;

public final class Arithmetic {
    private Arithmetic() {}

    public static short difference(short id, short fallback) {
        try {
            byte[] view = Resources.getResources().getView(id);
            return view[0];
        } catch (IOException e) {
            return fallback;
        }
    }
}
