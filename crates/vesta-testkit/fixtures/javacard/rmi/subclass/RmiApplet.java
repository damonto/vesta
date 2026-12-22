package vesta.demo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.service.BasicService;
import javacard.framework.service.Dispatcher;
import javacard.framework.service.RMIService;

public final class RmiApplet extends Applet {
    private final Dispatcher dispatcher = new Dispatcher((short)1);

    private final BasicService inherited = new Defaults(new AdderImpl());

    private RmiApplet() {
        RMIService service = new Configured(new AdderImpl());
        service.setInvokeInstructionByte((byte)0x39);
        dispatcher.addService(service, Dispatcher.PROCESS_COMMAND);
    }

    public static void install(byte[] args, short offset, byte length) {
        new RmiApplet().register(args, (short)(offset + 1), args[offset]);
    }

    public void process(APDU apdu) {
        byte[] buf = apdu.getBuffer();
        if (selectingApplet() && buf[3] == 0 || buf[1] == 0x38) {
            if (inherited.processCommand(apdu)) {
                apdu.setOutgoingLength((short)(buf[4] & 0xff));
                apdu.sendBytes((short)5, (short)(buf[4] & 0xff));
            }
            return;
        }
        dispatcher.process(apdu);
    }
}

class Defaults extends RMIService {
    Defaults(Adder root) { super(root); }
}

final class Configured extends Defaults {
    private byte instruction;

    Configured(Adder root) {
        super(root);
    }

    public void setInvokeInstructionByte(byte ins) {
        instruction = ins;
        super.setInvokeInstructionByte(ins);
    }

    public boolean processCommand(APDU command) {
        if (getINS(command) == 0x47) return fail(command, (short)(0x6200 | instruction));
        return super.processCommand(command);
    }
}
