package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import javacard.framework.MultiSelectable;

interface Reading {
    short read();
}

public abstract class ReadingApplet extends Applet implements Reading, MultiSelectable {
    private short active;

    public boolean select(boolean alreadyActive) {
        active = alreadyActive ? (short)1 : (short)0;
        return true;
    }

    public void deselect(boolean stillActive) {
        active = 0;
    }

    public abstract short read();

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        Reading source = this;
        Util.setShort(apdu.getBuffer(), (short)0, (short)(source.read() + active));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}

