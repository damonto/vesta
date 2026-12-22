package vesta.demo;

import javacard.framework.*;

interface Sample { short current(); }
interface Reading extends Sample {
    void adjust(short delta);
}

final class DoubleReading implements Reading {
    private short count;
    public short current() { return count; }
    public void adjust(short delta) { count += (short)(delta + delta); }
}

public final class InterfaceApplet extends Applet implements Reading {
    private short value;
    private Reading selected;

    public short current() { return value; }
    public void adjust(short delta) { value += delta; }

    public static void install(byte[] args, short offset, byte length) {
        InterfaceApplet app = new InterfaceApplet();
        app.selected = app;
        app.register(args, (short)(offset + 1), args[offset]);
    }

    private static short sample(Sample target) { return target.current(); }

    private static short update(Reading target, short delta) {
        target.adjust(delta);
        return sample(target);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[ISO7816.OFFSET_INS]) {
        case 0x40:
            Util.setShort(b, (short)0, update(selected, b[ISO7816.OFFSET_P1]));
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        case 0x41:
            selected = new DoubleReading();
            return;
        case 0x42:
            JCSystem.beginTransaction();
            selected = this;
            selected.adjust((short)12);
            JCSystem.abortTransaction();
            return;
        case 0x43:
            Object object = new Object();
            if (object instanceof Reading || !((Object)selected instanceof Reading))
                ISOException.throwIt((short)0x6984);
            try {
                selected = (Reading)object;
                ISOException.throwIt((short)0x6984);
            } catch (ClassCastException expected) { }
            try {
                update(null, (short)1);
                ISOException.throwIt((short)0x6984);
            } catch (NullPointerException expected) { }
            return;
        case 0x45:
            Reading joined = b[ISO7816.OFFSET_P1] == 0 ? this : new DoubleReading();
            Util.setShort(b, (short)0, update(joined, (short)4));
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        case 0x44:
            selected = this;
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
