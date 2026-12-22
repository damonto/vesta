package vesta.demo;

import javacard.framework.*;

interface Measured {
    void advance(short delta);
    short current();
}

class Counter implements Measured {
    private short value;

    Counter(short value) { this.value = value; }
    public void advance(short delta) { value += delta; }
    public short current() { return value; }
}

final class ScaledCounter extends Counter {
    private short factor;

    ScaledCounter(short value, short factor) {
        super(value);
        this.factor = factor;
    }

    public void advance(short delta) {
        super.advance((short)(factor * delta));
        factor++;
    }

    public short scale() { return factor; }
}

public final class InheritedHelpers extends Applet {
    private Counter base;
    private Counter scaled;
    private Measured measured;

    public static void install(byte[] args, short offset, byte length) {
        new InheritedHelpers().register(args, (short)(offset + 1), args[offset]);
    }

    private void advanceBoth(short delta) {
        base.advance(delta);
        scaled.advance(delta);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            base = new Counter((short)0x1234);
            scaled = new ScaledCounter((short)0x0100, (short)3);
            measured = scaled;
            return;
        case 0x41:
            if (base instanceof ScaledCounter || !(scaled instanceof ScaledCounter)
                    || measured != scaled || measured.current() != scaled.current())
                ISOException.throwIt((short)0x6984);
            Util.setShort(buffer, (short)0, base.current());
            Util.setShort(buffer, (short)2, scaled.current());
            Util.setShort(buffer, (short)4, ((ScaledCounter)scaled).scale());
            apdu.setOutgoingAndSend((short)0, (short)6);
            return;
        case 0x42:
            advanceBoth(buffer[ISO7816.OFFSET_P1]);
            return;
        case 0x43:
            JCSystem.beginTransaction();
            advanceBoth((short)9);
            scaled = base;
            JCSystem.abortTransaction();
            return;
        case 0x44:
            JCSystem.beginTransaction();
            measured.advance((short)2);
            short reading = measured.current();
            JCSystem.abortTransaction();
            Util.setShort(buffer, (short)0, reading);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
