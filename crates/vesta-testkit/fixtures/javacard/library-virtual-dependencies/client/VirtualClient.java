package vesta.virtualclient;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import vesta.reading.Reading;
import vesta.reader.Reader;

final class CustomReading extends Reading {
    public short value() { return 73; }
}

public final class VirtualClient extends Applet {
    private final Reading plain;
    private final Reading custom;

    private VirtualClient() {
        plain = new Reading();
        custom = new CustomReading();
    }

    public static void install(byte[] params, short offset, byte length) {
        new VirtualClient().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        Util.setShort(buffer, (short)0, Reader.read(plain));
        Util.setShort(buffer, (short)2, Reader.read(custom));
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
