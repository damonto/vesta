package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

// Converter puts the following utility classes before WideApplet in Class.cap.
// Their class records move WideApplet to offset 0x0116.
final class Before00 { private Before00() {} }
final class Before01 { private Before01() {} }
final class Before02 { private Before02() {} }
final class Before03 { private Before03() {} }
final class Before04 { private Before04() {} }
final class Before05 { private Before05() {} }
final class Before06 { private Before06() {} }
final class Before07 { private Before07() {} }
final class Before08 { private Before08() {} }
final class Before09 { private Before09() {} }
final class Before10 { private Before10() {} }
final class Before11 { private Before11() {} }
final class Before12 { private Before12() {} }
final class Before13 { private Before13() {} }
final class Before14 { private Before14() {} }
final class Before15 { private Before15() {} }
final class Before16 { private Before16() {} }
final class Before17 { private Before17() {} }
final class Before18 { private Before18() {} }
final class Before19 { private Before19() {} }
final class Before20 { private Before20() {} }
final class Before21 { private Before21() {} }

final class WideAccess {
    private WideAccess() {}

    static WideApplet lookup(Object value) {
        if (value instanceof WideApplet) return (WideApplet)value;
        return null;
    }

    static short read(WideApplet applet) {
        return applet.value;
    }

    static void write(WideApplet applet, short value) {
        applet.store(value);
    }
}

public final class WideApplet extends Applet {
    short value = (short)0x1234;

    void store(short value) {
        this.value = value;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new WideApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        WideApplet instance = WideAccess.lookup(this);
        if (buffer[ISO7816.OFFSET_INS] == 0x40) {
            Util.setShort(buffer, (short)0, WideAccess.read(instance));
            apdu.setOutgoingAndSend((short)0, (short)2);
        } else if (buffer[ISO7816.OFFSET_INS] == 0x41) {
            WideAccess.write(instance, Util.getShort(buffer, ISO7816.OFFSET_P1));
        } else if (buffer[ISO7816.OFFSET_INS] == 0x42) {
            if (WideAccess.lookup(apdu) != null) ISOException.throwIt((short)0x6f00);
        } else {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
