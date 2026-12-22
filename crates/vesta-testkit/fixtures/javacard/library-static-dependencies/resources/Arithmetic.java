package vesta.arithmetic;

import java.io.IOException;
import javacard.framework.Resources;

public final class Arithmetic {
    private Arithmetic() {}

    public static short difference(short left, short right) throws IOException {
        return (short)(Resources.getResources().getSize((short)7) + left - right);
    }
}
