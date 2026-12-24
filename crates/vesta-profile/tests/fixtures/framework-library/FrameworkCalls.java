package vesta.frameworklib;

import javacard.framework.*;

public final class FrameworkCalls {
    private FrameworkCalls() {}

    public static short change(byte[] data, boolean commit) {
        JCSystem.beginTransaction();
        Util.setShort(data, (short)0, (short)0x3142);
        if (commit) JCSystem.commitTransaction();
        else JCSystem.abortTransaction();
        return Util.getShort(data, (short)0);
    }

    public static void reply(APDU apdu, short value) {
        Util.setShort(apdu.getBuffer(), (short)0, value);
        apdu.setOutgoingAndSend((short)0, (short)2);
    }

    public static short reason(short value) {
        try {
            ISOException.throwIt(value);
        } catch (ISOException ex) {
            return ex.getReason();
        }
        return 0;
    }

    public static ISOException[] errors() {
        return new ISOException[2];
    }

    public static Shareable ask(byte[] data, byte length, byte parameter) {
        AID server = JCSystem.lookupAID(data, ISO7816.OFFSET_CDATA, length);
        return JCSystem.getAppletShareableInterfaceObject(server, parameter);
    }

    public static short catchLocal(Marker error) {
        try {
            throw error;
        } catch (Marker ex) {
            return (short)0x6254;
        }
    }

    public static short classify(Object value) {
        if (value instanceof APDU) return 1;
        if (value instanceof Marker) return ((Marker)value).value();
        return 0;
    }

    public static Shareable askDirect(Applet target, byte parameter) {
        return target.getShareableInterfaceObject(null, parameter);
    }

    public static short readReason(CardRuntimeException error) {
        return error.getReason();
    }

    public static Marker make(short value) {
        return new Detail(value);
    }

    public static Marker[] makeArray(short code) {
        Detail[] items = new Detail[1];
        items[0] = new Detail(code);
        return items;
    }

    public static short catchFresh(short value) {
        try {
            throw new Detail(value);
        } catch (Detail ex) {
            return ex.value();
        }
    }

    public static class Marker extends RuntimeException {
        public Marker() {}
        public short value() { return 0; }
    }

    static final class Detail extends Marker {
        private final short code;
        Detail(short code) { this.code = code; }
        private short read() { return code; }
        public short value() { return read(); }
    }
}
