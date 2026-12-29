package vesta.demo;

import javacard.framework.*;
import uicc.access.UICCException;
import uicc.system.UICCPlatform;

// package.py demo.cap uicc-system.der --additional-instance F0564553540102
//     --instance-params '' --instance-params F0564553540101
public final class UiccSystemApplet extends Applet implements Shareable {
    private byte[] saved;
    private boolean initialized;
    private final Object[] references = new Object[1];

    public static void install(byte[] data, short offset, byte length) {
        byte[] scratch = UICCPlatform.getTheVolatileByteArray();
        if (scratch.length < 256)
            ISOException.throwIt((short)0x6984);
        scratch[0]++;
        UiccSystemApplet applet = new UiccSystemApplet();
        applet.register(data, (short)(offset + 1), data[offset]);
        if (scratch != UICCPlatform.getTheVolatileByteArray())
            ISOException.throwIt((short)0x6984);
        scratch[1] = scratch[0];
        // The second instance receives the first instance's AID in C9.
        short privileges = (short)(offset + 1 + data[offset]);
        short params = (short)(privileges + 1 + data[privileges]);
        if (data[params] != 0) {
            AID peer = JCSystem.lookupAID(data, (short)(params + 1), data[params]);
            if (JCSystem.getAppletShareableInterfaceObject(peer, (byte)1) == null)
                ISOException.throwIt((short)0x6984);
        }
        applet.initialized = true;
    }

    public Shareable getShareableInterfaceObject(AID caller, byte parameter) {
        if (parameter != 0) {
            byte[] scratch = UICCPlatform.getTheVolatileByteArray();
            scratch[2] = scratch[1];
        }
        return this;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        if (!initialized) ISOException.throwIt((short)0x6984);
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
