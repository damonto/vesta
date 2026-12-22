package vesta.demo;

import javacard.framework.*;

final class CounterService implements ExportedCounter {
    private short value;

    public short add(short delta) {
        value += delta;
        return value;
    }
}

public final class ShareableApplet extends Applet {
    private Shareable service;

    private ShareableApplet() {
        service = new CounterService();
    }

    public static void install(byte[] params, short off, byte len) {
        AID instance = new AID(params, (short)(off + 1), params[off]);
        if (JCSystem.getAppletShareableInterfaceObject(instance, (byte)0) != null)
            ISOException.throwIt((short)0x6984);
        new ShareableApplet().register(params, (short)(off + 1), params[off]);
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (client == null) return null;
        if (client != JCSystem.getAID()) {
            if (parameter == -1) ISOException.throwIt((short)0x6999);
            return parameter == 5 ? service : null;
        }
        if (parameter == -1) ISOException.throwIt((short)0x6999);
        return parameter == 4 ? service : null;
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buf = apdu.getBuffer();
        if (buf[ISO7816.OFFSET_INS] == 0x41) {
            if (JCSystem.getAppletShareableInterfaceObject(null, (byte)1) != null ||
                JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte)2) != null ||
                JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte)-1) != null ||
                JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte)4) != service)
                ISOException.throwIt((short)0x6984);
            return;
        }
        if (buf[ISO7816.OFFSET_INS] == 0x42) {
            byte n = (byte)apdu.setIncomingAndReceive();
            AID server = new AID(buf, ISO7816.OFFSET_CDATA, n);
            try {
                byte request = buf[ISO7816.OFFSET_P1];
                Shareable first = JCSystem.getAppletShareableInterfaceObject(server, request);
                if ((first != null) != (request == 5) ||
                    first != JCSystem.getAppletShareableInterfaceObject(server, request))
                    ISOException.throwIt((short)0x6984);
            } catch (SecurityException e) {
                ISOException.throwIt((short)0x6982);
            }
            return;
        }
        if (buf[ISO7816.OFFSET_INS] == 0x43) {
            JCSystem.beginTransaction();
            ExportedCounter counter = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte)4);
            counter.add((short)12);
            JCSystem.abortTransaction();
            return;
        }
        if (buf[ISO7816.OFFSET_INS] == 0x44) {
            byte n = (byte)apdu.setIncomingAndReceive();
            AID server = new AID(buf, ISO7816.OFFSET_CDATA, n);
            if (JCSystem.getAppletShareableInterfaceObject(server, (byte)-1) != null ||
                JCSystem.getAppletShareableInterfaceObject(server, (byte)4) != null)
                ISOException.throwIt((short)0x6984);
            ExportedCounter target = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(server, (byte)5);
            if (target == null || target == service ||
                target != JCSystem.getAppletShareableInterfaceObject(server, (byte)5))
                ISOException.throwIt((short)0x6984);
            JCSystem.beginTransaction();
            short count = target.add(buf[ISO7816.OFFSET_P1]);
            if (buf[ISO7816.OFFSET_P2] == 0) JCSystem.abortTransaction();
            else JCSystem.commitTransaction();
            Util.setShort(buf, (short)0, count);
            apdu.setOutgoingAndSend((short)0, (short)2);
            return;
        }
        if (buf[ISO7816.OFFSET_INS] != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        if ((Object)this instanceof Shareable || !((Object)service instanceof Shareable))
            ISOException.throwIt((short)0x6984);
        ExportedCounter counter = (ExportedCounter)JCSystem.getAppletShareableInterfaceObject(JCSystem.getAID(), (byte)4);
        Util.setShort(buf, (short)0, counter.add(buf[ISO7816.OFFSET_P1]));
        apdu.setOutgoingAndSend((short)0, (short)2);
    }
}
