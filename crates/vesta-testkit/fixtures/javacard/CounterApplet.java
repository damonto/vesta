package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;

public abstract class CounterApplet extends Applet implements ExtendedLength {
    private short count;

    protected CounterApplet(short initial) {
        count = initial;
    }

    protected abstract short increment();

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte[] buffer = command.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x40:
                break;
            case 0x41:
                count += increment();
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        Util.setShort(buffer, (short)0, count);
        command.setOutgoingAndSend((short)0, (short)2);
    }
}
