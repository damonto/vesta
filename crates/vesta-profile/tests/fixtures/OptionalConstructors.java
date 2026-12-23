package vesta.optionalctors;

import javacard.framework.*;
import javacardx.framework.math.*;
import javacardx.framework.tlv.*;
import javacardx.framework.util.UtilException;
import javacardx.framework.string.StringException;

final class Tag extends BERTag {
    public void init(byte[] buffer, short offset) { buffer[offset] = 6; }
}

final class Tlv extends BERTLV {
    public short init(byte[] buffer, short offset, short length) { return length; }
}

public final class OptionalConstructors extends Applet {
    public static void install(byte[] data, short offset, byte length) {
        new OptionalConstructors().register(data, (short)(offset + 1), data[offset]);
    }
    public void process(APDU command) {
        if (selectingApplet()) return;
        switch (command.getBuffer()[1]) {
        case 1:
            BCDUtil first = new BCDUtil();
            if (first != new BCDUtil() && new ParityBit() != null)
                ISOException.throwIt((short)0x6201);
            break;
        case 2:
            StringException s = new StringException((short)0x6202);
            try { throw s; } catch (StringException e) {
                if (e == s) ISOException.throwIt(e.getReason());
            }
            break;
        case 3:
            UtilException u = new UtilException((short)0x6203);
            try { throw u; } catch (UtilException e) {
                if (e == u) ISOException.throwIt(e.getReason());
            }
            break;
        case 4:
            TLVException t = new TLVException((short)0x6204);
            try { throw t; } catch (TLVException e) {
                if (e == t) ISOException.throwIt(e.getReason());
            }
            break;
        case 5:
            if (new Tag() != null && new Tlv() != null)
                ISOException.throwIt((short)0x6205);
            break;
        case 6:
            BERTag tag = new Tag();
            BERTLV value = new Tlv();
            byte[] buffer = command.getBuffer();
            tag.init(buffer, (short)0);
            if (value.init(buffer, (short)0, (short)buffer[0]) == 6)
                ISOException.throwIt((short)0x6206);
        }
    }
}
