package demo;
import javacard.framework.*;
public final class Factory extends Applet {
    private Factory() {}
    public static void install(byte[] data, short offset, byte length) { create(data, offset); }
    private static void create(byte[] data, short offset) { new Factory().register(data, (short)(offset + 1), data[offset]); }
    public void process(APDU apdu) { if (!selectingApplet()) ISOException.throwIt((short)0x6123); }
}
