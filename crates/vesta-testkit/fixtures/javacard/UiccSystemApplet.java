package vesta.demo;

import javacard.framework.*;
import uicc.access.UICCException;
import uicc.system.UICCPlatform;

public final class UiccSystemApplet extends Applet {
    private byte[] saved;
    private final Object[] references = new Object[1];

    public static void install(byte[] data, short offset, byte length) {
        checkInstallContext();
        new UiccSystemApplet().register(data, (short)(offset + 1), data[offset]);
        checkInstallContext();
    }

    private static void checkInstallContext() {
        try {
            UICCPlatform.getTheVolatileByteArray();
            ISOException.throwIt((short)0x6984);
        } catch (SecurityException expected) { }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] command = apdu.getBuffer();
        if (command[1] == 0x41) {
            try {
                UICCException.throwIt(Util.getShort(command, (short)2));
            } catch (UICCException e) {
                Util.setShort(command, (short)0, e.getReason());
                e.setReason(UICCException.FILE_NOT_FOUND);
                CardRuntimeException base = e;
                Util.setShort(command, (short)2, base.getReason());
            }
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        }
        JCSystem.beginTransaction();
        byte[] scratch = UICCPlatform.getTheVolatileByteArray();
        scratch[255] = command[2];
        JCSystem.abortTransaction();
        if (scratch != UICCPlatform.getTheVolatileByteArray() || scratch == command)
            ISOException.throwIt((short)0x6984);
        try {
            saved = scratch;
            ISOException.throwIt((short)0x6984);
        } catch (SecurityException expected) { }
        try {
            references[0] = scratch;
            ISOException.throwIt((short)0x6984);
        } catch (SecurityException expected) { }
        command[0] = scratch[255];
        Util.setShort(command, (short)1, (short)scratch.length);
        apdu.setOutgoingAndSend((short)0, (short)3);
    }
}
