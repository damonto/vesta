package vesta.alternate;

import javacard.framework.Applet;
import vesta.demo.ExportedCounter;

public abstract class AlternateBase extends Applet implements ExportedCounter {
    private short count;

    public short add(short delta) {
        count += delta;
        return count;
    }
}
