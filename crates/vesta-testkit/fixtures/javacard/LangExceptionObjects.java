package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;

class LocalBoundsException extends ArrayIndexOutOfBoundsException {}

public final class LangExceptionObjects extends Applet {
    private IndexOutOfBoundsException saved;

    public static void install(byte[] params, short offset, byte length) {
        new LangExceptionObjects().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU command) {
        if (selectingApplet()) return;
        byte ins = command.getBuffer()[1];
        RuntimeException original;
        switch (ins) {
            case 0x40: original = new IndexOutOfBoundsException(); break;
            case 0x41: original = new ArrayIndexOutOfBoundsException(); break;
            case 0x42: original = new NegativeArraySizeException(); break;
            case 0x43: original = new NullPointerException(); break;
            case 0x44: original = new ClassCastException(); break;
            case 0x45: original = new ArithmeticException(); break;
            case 0x46: original = new SecurityException(); break;
            case 0x47: saved = new LocalBoundsException(); original = saved; break;
            case 0x48: original = saved; break;
            case 0x49:
                try {
                    byte[] buffer = command.getBuffer();
                    buffer[buffer.length] = 0;
                } catch (ArrayIndexOutOfBoundsException vmProvided) {
                    try {
                        saved = vmProvided;
                    } catch (SecurityException expected) {
                        ISOException.throwIt((short)0x6109);
                    }
                }
                ISOException.throwIt((short)0x6985);
                return;
            default: ISOException.throwIt((short)0x6d00); return;
        }
        try {
            throw original;
        } catch (IndexOutOfBoundsException bounds) {
            if (bounds != original) ISOException.throwIt((short)0x6985);
            if (bounds instanceof LocalBoundsException) ISOException.throwIt((short)0x6107);
            if (bounds instanceof ArrayIndexOutOfBoundsException) ISOException.throwIt((short)0x6101);
            ISOException.throwIt((short)0x6100);
        } catch (RuntimeException runtime) {
            if (runtime != original) ISOException.throwIt((short)0x6985);
            if (runtime instanceof NegativeArraySizeException) ISOException.throwIt((short)0x6102);
            if (runtime instanceof NullPointerException) ISOException.throwIt((short)0x6103);
            if (runtime instanceof ClassCastException) ISOException.throwIt((short)0x6104);
            if (runtime instanceof ArithmeticException) ISOException.throwIt((short)0x6105);
            if (runtime instanceof SecurityException) ISOException.throwIt((short)0x6106);
            ISOException.throwIt((short)0x6984);
        }
    }
}
