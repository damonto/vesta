package vesta.arithmetic;

import java.io.IOException;
import javacard.framework.Resources;

public final class Arithmetic {
    public static byte[] saved;
    private Arithmetic() {}
    public static short difference(short id, short fallback) {
        try {
            byte[] view = Resources.getResources().getView(id);
            saved = view;
            return -1;
        } catch (SecurityException expected) {
            return fallback;
        } catch (IOException e) {
            return -2;
        }
    }
}
