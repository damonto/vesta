package vesta.demo;

import javacard.framework.*;
import javacard.framework.service.ServiceException;

public final class ServiceExceptionApplet extends Applet {
    private final ServiceException saved = new ServiceException((short)0x1357);
    private final ServiceException other = new ServiceException((short)0x2468);

    private void raiseSaved() {
        throw saved;
    }

    public static void install(byte[] parameters, short offset, byte length) {
        new ServiceExceptionApplet().register(parameters, (short)(offset + 1), parameters[offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) return;
        byte[] buffer = apdu.getBuffer();
        byte ins = buffer[ISO7816.OFFSET_INS];
        short reason = Util.getShort(buffer, ISO7816.OFFSET_P1);
        if (ins == 0x41 || ins == 0x42) {
            if (ins == 0x41) {
                JCSystem.beginTransaction();
                saved.setReason(reason);
                JCSystem.abortTransaction();
            }
            try {
                raiseSaved();
            } catch (CardRuntimeException e) {
                if (e != saved || e == other) ISOException.throwIt(ISO7816.SW_UNKNOWN);
                Util.setShort(buffer, (short)0, e.getReason());
                Util.setShort(buffer, (short)2, other.getReason());
            }
            apdu.setOutgoingAndSend((short)0, (short)4);
            return;
        }
        if (ins != 0x40) ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        try {
            try {
                ServiceException.throwIt(reason);
            } catch (ServiceException e) {
                Util.setShort(buffer, (short)0, e.getReason());
                e.setReason(ServiceException.COMMAND_IS_FINISHED);
                throw e;
            }
        } catch (CardRuntimeException e) {
            Util.setShort(buffer, (short)2, e.getReason());
        }
        apdu.setOutgoingAndSend((short)0, (short)4);
    }
}
