package vesta.demo;

import javacard.framework.*;

final class Anchor {
    private Meter target;
    Anchor(Meter target) { this.target = target; }
    Meter read() { return target; }
}

final class Meter {
    private short value;
    private byte step;
    Meter peer;
    private byte[] witness;
    private Object[] anchors;

    private Meter(short seed) { value = seed; }

    Meter(short seed, byte step) {
        this(seed);
        this.step = step;
        witness = new byte[1];
        witness[0] = step;
        anchors = new Object[] { new Anchor(this) };
    }

    public boolean equals(Object other) {
        return super.equals(other) || (other != null && other == peer);
    }

    private short increment() { return value += step; }
    short advance() { return increment(); }
    short read() {
        if (witness[0] != step || ((Anchor)anchors[0]).read() != this) ISOException.throwIt((short)0x6984);
        return value;
    }
}

public final class HelperObjects extends Applet {
    private Meter left;
    private Object right;

    public static void install(byte[] data, short offset, byte length) {
        new HelperObjects().register(data, (short)(offset + 1), data[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        switch (buf[ISO7816.OFFSET_INS]) {
        case 0x40:
            left = new Meter((short)0x1234, (byte)-1);
            right = new Meter((short)0x4567, (byte)2);
            left.peer = (Meter)right;
            left.peer.peer = left;
            return;
        case 0x41:
            if (!(right instanceof Meter) || left == right || left.peer != right || left.peer.peer != left
                    || !right.equals(left) || !left.equals(left) || left.equals(null))
                ISOException.throwIt((short)0x6984);
            Util.setShort(buf, (short)0, left.read());
            Util.setShort(buf, (short)2, ((Meter)right).read());
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        case 0x42:
            left.advance();
            ((Meter)right).advance();
            return;
        case 0x43:
            JCSystem.beginTransaction();
            left.advance();
            left.peer = new Meter((short)0, (byte)0);
            right = left.peer;
            JCSystem.abortTransaction();
            return;
        case 0x44:
            try {
                Anchor wrong = (Anchor)right;
                wrong.read();
                ISOException.throwIt((short)0x6984);
            } catch (ClassCastException expected) { }
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
