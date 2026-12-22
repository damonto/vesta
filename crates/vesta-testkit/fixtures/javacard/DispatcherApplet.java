package vesta.demo;

import javacard.framework.*;
import javacard.framework.service.*;

public final class DispatcherApplet extends Applet implements Service {
    private final Dispatcher router = new Dispatcher((short)3);

    private final Service extra = new InputService();

    private static final class InputService implements Service {
        public boolean processDataIn(APDU apdu) {
            byte[] b = apdu.getBuffer();
            b[5] = (byte)(b[5] + 1);
            return true;
        }
        public boolean processCommand(APDU apdu) { return false; }
        public boolean processDataOut(APDU apdu) { return false; }
    }

    private DispatcherApplet() {
        router.addService(this, Dispatcher.PROCESS_INPUT_DATA);
        router.addService(this, Dispatcher.PROCESS_COMMAND);
        router.addService(this, Dispatcher.PROCESS_OUTPUT_DATA);
    }
    public static void install(byte[] b, short off, byte len) {
        new DispatcherApplet().register(b, (short)(off + 1), b[off]);
    }
    public boolean processDataIn(APDU apdu) {
        apdu.getBuffer()[5] = 0x11;
        return false;
    }
    public boolean processCommand(APDU apdu) {
        byte[] b = apdu.getBuffer();
        if (b[1] == 0x45 || b[1] == 0x4b) ServiceException.throwIt((short)0x1234);
        apdu.setOutgoing();
        b[2] = (byte)0x90;
        b[3] = 0;
        b[4] = 3;
        b[6] = 0x22;
        return true;
    }
    public boolean processDataOut(APDU apdu) {
        apdu.getBuffer()[7] = 0x33;
        return true;
    }
    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        switch (b[1]) {
        case 0x40: case 0x4b: router.process(apdu); break;
        case 0x41: case 0x45:
            Exception err = router.dispatch(apdu, b[2]);
            ISOException.throwIt(err == null ? (short)0x6d01 : (short)0x6f01);
            break;
        case 0x42: router.removeService(this, b[2]); break;
        case 0x43: router.addService(this, b[2]); break;
        case 0x44:
            JCSystem.beginTransaction();
            router.removeService(this, b[2]);
            JCSystem.abortTransaction();
            break;
        case 0x46: case 0x47: case 0x48: case 0x49:
            try {
                if (b[1] == 0x46) router.addService(extra, b[2]);
                else if (b[1] == 0x47) router.removeService(extra, b[2]);
                else if (b[1] == 0x48) router.addService(null, b[2]);
                else new Dispatcher((short)-1);
            } catch (ServiceException e) {
                ISOException.throwIt((short)(0x6f10 + e.getReason()));
            }
            break;
        case 0x4a:
            if (!extra.processDataIn(apdu)) ISOException.throwIt((short)0x6f09);
            apdu.setOutgoingAndSend((short)5, (short)1);
            break;
        default: ISOException.throwIt((short)0x6d00);
        }
    }
}
