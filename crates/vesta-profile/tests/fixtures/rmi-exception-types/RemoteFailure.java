package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.CardRemoteObject;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class RemoteFailure extends Applet implements Failure {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private RemoteFailure() {
        CardRemoteObject.export(this);
        dispatcher.addService(new RMIService(this), Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new RemoteFailure().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        dispatcher.process(apdu);
    }

    public void fail(byte type) throws Throwable {
        switch (type) {
            case 0: throw new java.lang.Throwable();
            case 1: throw new java.lang.ArithmeticException();
            case 2: throw new java.lang.ArrayIndexOutOfBoundsException();
            case 3: throw new java.lang.ArrayStoreException();
            case 4: throw new java.lang.ClassCastException();
            case 5: throw new java.lang.Exception();
            case 6: throw new java.lang.IndexOutOfBoundsException();
            case 7: throw new java.lang.NegativeArraySizeException();
            case 8: throw new java.lang.NullPointerException();
            case 9: throw new java.lang.RuntimeException();
            case 10: throw new java.lang.SecurityException();
            case 11: throw new java.io.IOException();
            case 12: throw new java.rmi.RemoteException();
            case (byte)0x20: javacard.framework.APDUException.throwIt((short)0x1234); return;
            case (byte)0x21: javacard.framework.CardException.throwIt((short)0x1234); return;
            case (byte)0x22: javacard.framework.CardRuntimeException.throwIt((short)0x1234); return;
            case (byte)0x23: javacard.framework.ISOException.throwIt((short)0x1234); return;
            case (byte)0x24: javacard.framework.PINException.throwIt((short)0x1234); return;
            case (byte)0x25: javacard.framework.SystemException.throwIt((short)0x1234); return;
            case (byte)0x26: javacard.framework.TransactionException.throwIt((short)0x1234); return;
            case (byte)0x27: javacard.framework.UserException.throwIt((short)0x1234); return;
            case (byte)0x30: javacard.security.CryptoException.throwIt((short)0x1234); return;
            case (byte)0x40: javacard.framework.service.ServiceException.throwIt((short)0x1234); return;
            case (byte)0x70: javacardx.framework.tlv.TLVException.throwIt((short)0x1234); return;
            case (byte)0x80: javacardx.framework.util.UtilException.throwIt((short)0x1234); return;
            case (byte)0x81: uicc.toolkit.ToolkitException.throwIt((short)0x1234); return;
            default: return;
        }
    }
}
