package vesta.demo;

import javacard.framework.*;
import javacard.framework.service.*;

public final class CsfServiceApplet extends Applet {
    private final BasicService api = new BasicService();
    private final Dispatcher dispatcher = new Dispatcher((short)2);
    private final Worker worker = new Worker();

    private static class RemoteWorker extends BasicService implements RemoteService {}

    private static final class Worker extends RemoteWorker {
        public byte getCLA(APDU apdu) {
            return (byte)(super.getCLA(apdu) + 1);
        }
        public boolean processCommand(APDU apdu) {
            byte[] b = apdu.getBuffer();
            short p1 = getP1(apdu);
            if (p1 == 1) return fail(apdu, (short)0x6281);
            if (p1 == 2) {
                setOutputLength(apdu, (short)256);
                Util.arrayFillNonAtomic(b, (short)5, (short)256, (byte)0x55);
                return succeed(apdu);
            }
            if (p1 == 3) {
                setOutputLength(apdu, (short)0);
                return succeed(apdu);
            }
            b[5] = getCLA(apdu);
            b[6] = getINS(apdu);
            b[7] = getP2(apdu);
            setOutputLength(apdu, (short)3);
            return succeedWithStatusWord(apdu, (short)0x6282);
        }
    }

    private CsfServiceApplet() {
        dispatcher.addService(api, Dispatcher.PROCESS_COMMAND);
        dispatcher.addService(worker, Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] b, short off, byte len) {
        new CsfServiceApplet().register(b, (short)(off + 1), b[off]);
    }

    public void process(APDU apdu) {
        if (api.selectingApplet()) return;
        byte[] b = apdu.getBuffer();
        try {
            switch (b[1]) {
            case 0x40: dispatcher.process(apdu); return;
            case 0x41:
                short n = api.receiveInData(apdu);
                if (n != api.receiveInData(apdu) || api.isProcessed(apdu)) ISOException.throwIt((short)0x6f11);
                api.setStatusWord(apdu, (short)0x9000);
                api.setOutputLength(apdu, n);
                api.setProcessed(apdu);
                api.setProcessed(apdu);
                if (!api.isProcessed(apdu) || api.getStatusWord(apdu) != (short)0x9000) ISOException.throwIt((short)0x6f12);
                apdu.setOutgoingLength(api.getOutputLength(apdu));
                apdu.sendBytes((short)5, n);
                return;
            case 0x42: api.getOutputLength(apdu); return;
            case 0x43: api.getStatusWord(apdu); return;
            case 0x44: api.setProcessed(apdu); api.getP2(apdu); return;
            case 0x45: api.setOutputLength(apdu, (short)257); return;
            case 0x46: api.setProcessed(apdu); api.receiveInData(apdu); return;
            case 0x49:
                RemoteService remote = worker;
                if (remote.processDataIn(apdu) || remote.processDataOut(apdu))
                    ISOException.throwIt((short)0x6f14);
                if (!remote.processCommand(apdu)) ISOException.throwIt((short)0x6f15);
                ISOException.throwIt(api.getStatusWord(apdu));
                return;
            case 0x48:
                BasicService selected = worker;
                b[5] = selected.getCLA(apdu);
                apdu.setOutgoingAndSend((short)5, (short)1);
                return;
            case 0x47:
                if (api.processDataIn(null) || api.processCommand(null) || api.processDataOut(null)) ISOException.throwIt((short)0x6f13);
                return;
            default: ISOException.throwIt((short)0x6d00);
            }
        } catch (ServiceException e) {
            ISOException.throwIt((short)(0x6f00 + e.getReason()));
        }
    }
}
