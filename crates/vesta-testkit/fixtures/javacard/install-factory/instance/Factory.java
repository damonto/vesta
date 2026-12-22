package demo;
import javacard.framework.*;
public final class Factory extends Applet {
    Factory() { register(); }
    public static void install(byte[] data, short offset, byte length) { new Builder().create(); }
    public void process(APDU apdu) { if (!selectingApplet()) ISOException.throwIt((short)0x6123); }
}
final class Builder {
    void create() { new Factory(); }
}
