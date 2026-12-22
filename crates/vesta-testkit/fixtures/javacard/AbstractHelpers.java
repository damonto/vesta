package vesta.demo;

import javacard.framework.*;

interface Adjustment {
    short adjust(short value);
}

interface Tagged {
    short tag();
}

abstract class BaseAdjustment implements Adjustment {
    protected short total;

    BaseAdjustment(short initial) { total = initial; }
    public abstract short adjust(short value);
    public short twice(short delta) { return adjust(adjust(delta)); }
}

final class Adding extends BaseAdjustment implements Tagged {
    public short tag() { return 1; }
    Adding(short initial) { super(initial); }
    public short adjust(short value) { total += value; return total; }
}

final class Subtracting extends BaseAdjustment implements Tagged {
    public short tag() { return 2; }
    Subtracting(short initial) { super(initial); }
    public short adjust(short value) { total -= value; return total; }
}

public final class AbstractHelpers extends Applet {
    private BaseAdjustment first;
    private BaseAdjustment second;
    private Adjustment selected;

    public static void install(byte[] data, short offset, byte length) {
        new AbstractHelpers().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
        case 0x40:
            first = new Adding((short)100);
            second = new Subtracting((short)50);
            selected = second;
            return;
        case 0x41:
            Util.setShort(buffer, (short)0, first.total);
            Util.setShort(buffer, (short)2, second.total);
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x42:
            short a = first.twice((short)5);
            short b = selected.adjust((short)3);
            Util.setShort(buffer, (short)0, a);
            Util.setShort(buffer, (short)2, b);
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x43:
            JCSystem.beginTransaction();
            selected = first;
            selected.adjust((short)55);
            second.twice((short)14);
            JCSystem.abortTransaction();
            return;
        case 0x44:
            Tagged tagged;
            if (buffer[ISO7816.OFFSET_P1] == 0) tagged = (Adding) first;
            else tagged = (Subtracting) second;
            Util.setShort(buffer, (short)0, tagged.tag());
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
