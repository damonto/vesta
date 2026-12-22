package vesta.demo;

import java.io.IOException;
import javacard.framework.*;

public final class ResourcesApplet extends Applet {
    private short viewOffset;
    private short viewLength;
    private byte[] denied;
    private Resources directory = Resources.getResources();

    public static void install(byte[] params, short offset, byte length) {
        new ResourcesApplet().register(params, (short)(offset + 1), params[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        Resources resources = directory;
        short size = 1;
        try {
            byte[] saved = resources.getView((short)42, viewOffset, viewLength);
            switch (ins) {
                case 0x40:
                    size = Util.setShort(buffer, (short)0, resources.getSize((short)42));
                    break;
                case 0x41:
                    byte[] all = resources.getView((short)42);
                    size = Util.arrayCopy(all, (short)0, buffer, (short)0, (short)all.length);
                    break;
                case 0x42:
                    saved = resources.getView((short)42, (short)buffer[2], (short)buffer[3]);
                    viewOffset = buffer[2];
                    viewLength = buffer[3];
                    buffer[0] = (byte)saved.length;
                    break;
                case 0x43:
                    size = Util.arrayCopy(saved, (short)0, buffer, (short)0, (short)saved.length);
                    break;
                case 0x44:
                    saved[buffer[2]] = buffer[3];
                    break;
                case 0x45:
                    Util.arrayFillNonAtomic(saved, (short)0, (short)1, (byte)0);
                    break;
                case 0x46:
                    size = Util.setShort(buffer, (short)0, resources.getSize((short)99));
                    break;
                case 0x47:
                    saved = resources.getView((short)99);
                    break;
                case 0x48:
                    buffer[0] = (byte)(JCSystem.isArrayView(saved) ? 1 : 0);
                    buffer[1] = (byte)(JCSystem.isArrayView(buffer) ? 1 : 0);
                    buffer[2] = (byte)(JCSystem.isArrayView(null) ? 1 : 0);
                    size = Util.setShort(buffer, (short)3, JCSystem.getAttributes(saved));
                    break;
                case 0x49:
                    size = Util.setShort(buffer, (short)0, JCSystem.getAttributes(buffer));
                    break;
                case 0x4a:
                    buffer[0] = (byte)(directory == Resources.getResources() ? 1 : 0);
                    buffer[1] = JCSystem.isTransient(directory);
                    buffer[2] = JCSystem.isTransient(saved);
                    size = 3;
                    break;
                case 0x4b:
                    denied = saved;
                    buffer[0] = 0;
                    break;
                case 0x4c:
                    Object[] slots = new Object[1];
                    byte[] ordinary = new byte[1];
                    slots[0] = ordinary;
                    try {
                        slots[0] = saved;
                        buffer[0] = 0;
                    } catch (SecurityException expected) {
                        buffer[0] = 0x53;
                    }
                    buffer[1] = (byte)(slots[0] == ordinary ? 1 : 0);
                    size = 2;
                    break;
                default:
                    ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
            }
        } catch (SystemException ex) {
            size = Util.setShort(buffer, (short)0, ex.getReason());
        } catch (IOException ex) {
            buffer[0] = 0x49;
        } catch (SecurityException ex) {
            buffer[0] = 0x53;
        } catch (ArrayIndexOutOfBoundsException ex) {
            buffer[0] = 0x42;
        }
        apdu.setOutgoingAndSend((short)0, size);
    }
}
