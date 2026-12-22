package vesta.demo;

import javacard.framework.*;
import javacard.framework.service.*;

// Uses the common service format shared by the service and its dispatcher.
public final class BasicServiceApplet extends Applet {
    private final Formatter service = new Formatter();
    private final Dispatcher dispatcher = new Dispatcher((short)3);

    private BasicServiceApplet() {
        dispatcher.addService(service, Dispatcher.PROCESS_INPUT_DATA);
        dispatcher.addService(service, Dispatcher.PROCESS_COMMAND);
        dispatcher.addService(service, Dispatcher.PROCESS_OUTPUT_DATA);
    }

    public static void install(byte[] args, short offset, byte length) {
        new BasicServiceApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        if (service.selectingApplet()) return;
        if (apdu.getBuffer()[1] == 0x45) {
            BasicService base = service;
            ISOException.throwIt(base.processCommand(apdu) ? (short)0x6283 : (short)0x6f03);
        }
        dispatcher.process(apdu);
    }
}

final class Formatter extends BasicService {
    public boolean processCommand(APDU apdu) {
        byte[] data = apdu.getBuffer();
        byte ins = getINS(apdu);
        if (ins == 0x40) {
            short count = receiveInData(apdu);
            if (receiveInData(apdu) != count) return fail(apdu, (short)0x6f01);
            setOutputLength(apdu, count);
            return succeed(apdu);
        }
        if (ins == 0x41) {
            data[5] = getCLA(apdu);
            data[6] = ins;
            data[7] = getP1(apdu);
            data[8] = getP2(apdu);
            setOutputLength(apdu, (short)4);
            setProcessed(apdu);
            setProcessed(apdu);
            setStatusWord(apdu, (short)0x6281);
            return isProcessed(apdu) && getOutputLength(apdu) == 4 && getStatusWord(apdu) == (short)0x6281;
        }
        if (ins == 0x42) {
            setOutputLength(apdu, (short)256);
            if (!succeed(apdu) || getOutputLength(apdu) != 256) return fail(apdu, (short)0x6f02);
            data[260] = (byte)0xff;
            return true;
        }
        if (ins == 0x43) return fail(apdu, (short)0x6985);
        if (ins == 0x44) {
            short before = 0;
            try { getOutputLength(apdu); } catch (ServiceException e) { before = e.getReason(); }
            setOutputLength(apdu, (short)2);
            setProcessed(apdu);
            data[5] = (byte)before;
            try { getP1(apdu); } catch (ServiceException e) { data[6] = (byte)e.getReason(); }
            return succeedWithStatusWord(apdu, (short)0x6282);
        }
        if (ins == 0x45) return !super.processCommand(apdu);
        return super.processCommand(apdu);
    }
}
