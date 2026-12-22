package vesta.virtualclient;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.reading.Reading;
import vesta.reader.Reader;

class CustomReading extends Reading {
    public short value() {
        Object arr = new CustomReading[3];
        return arr instanceof CustomReading[] ? (short)73 : (short)0;
    }
}

final class Child extends CustomReading {}

public final class VirtualClient extends Applet {
    private final Reading plain;
    private final Reading custom;
    private VirtualClient() { plain = new Reading(); custom = new Child(); }
    public static void install(byte[] data, short offset, byte length) { new VirtualClient().register(data, (short)(offset + 1), data[offset]); }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short)0, Reader.read(plain));
        Util.setShort(buffer, (short)2, Reader.read(custom));
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
